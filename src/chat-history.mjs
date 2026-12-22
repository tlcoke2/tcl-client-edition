/** Private durable engineering chat threads.
 * AES-256-GCM protects chat contents against casual plaintext disclosure on disk.
 * The local decryption key lives on the same workstation; full disk encryption and
 * OS account protection are still necessary against host compromise.
 */
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';

const ID = /^[0-9a-f]{24}$/;
const iso=()=>new Date().toISOString();
function atomic(file,contents){
  const temp=file+'.'+process.pid+'.tmp';
  fs.writeFileSync(temp,contents,{mode:0o600,flag:'w'});
  try{fs.renameSync(temp,file);}catch(e){try{fs.rmSync(temp,{force:true});}catch{}throw e;}
}
function clipped(text,max){return String(text??'').replace(/\u0000/g,'').slice(0,max);}
function checkText(text,max=5000){if(typeof text!=='string'||text.length>max)throw new Error('Message exceeds local chat limit.');return text;}
export function openChatHistory(dir,{keyName='chat-history.key',fileName='chat-history.enc'}={}){
  fs.mkdirSync(dir,{recursive:true,mode:0o700});
  const keyfile=path.join(dir,keyName),storefile=path.join(dir,fileName);
  if(!fs.existsSync(keyfile)){
    if(fs.existsSync(storefile))throw new Error('Chat encryption key missing: refusing to overwrite existing chat history. Restore the key from backup.');
    fs.writeFileSync(keyfile,randomBytes(32),{mode:0o600,flag:'wx'});
  }
  const key=fs.readFileSync(keyfile);
  if(key.length!==32)throw new Error('Chat history encryption key is invalid.');
  let db={schema:1,threads:[]};
  if(fs.existsSync(storefile)){
    try{
      const raw=JSON.parse(fs.readFileSync(storefile,'utf8'));
      if(raw.version!==1||typeof raw.iv!=='string'||typeof raw.tag!=='string'||typeof raw.data!=='string')throw new Error('Unrecognised encrypted data.');
      const d=createDecipheriv('aes-256-gcm',key,Buffer.from(raw.iv,'base64'));
      d.setAuthTag(Buffer.from(raw.tag,'base64'));
      db=JSON.parse(Buffer.concat([d.update(Buffer.from(raw.data,'base64')),d.final()]).toString('utf8'));
      if(db.schema!==1||!Array.isArray(db.threads))throw new Error('Unexpected chat history schema.');
    }catch(e){throw new Error('Encrypted chat history failed integrity validation; will not overwrite it. '+e.message);}
  }
  function save(){
    const data=Buffer.from(JSON.stringify(db));
    if(data.length>16_000_000)throw new Error('Chat storage limit reached; archive old history before adding more.');
    const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv),payload=Buffer.concat([c.update(data),c.final()]);
    atomic(storefile,JSON.stringify({version:1,iv:iv.toString('base64'),tag:c.getAuthTag().toString('base64'),data:payload.toString('base64')}));
  }
  function thread(id){if(!ID.test(id||''))throw new Error('Invalid chat ID.');const t=db.threads.find(t=>t.id===id);if(!t)throw new Error('Chat not found.');return t;}
  function list(){return [...db.threads].sort((a,b)=>b.updatedAt.localeCompare(a.updatedAt)).map(({messages,...t})=>({...t,messageCount:messages.length}));}
  function create({title='New engineering chat',projectId='',model=''}={}){
    if(db.threads.length>=250)throw new Error('Maximum number of chats reached; export/archive before creating another. No chats were deleted.');
    const t={id:randomBytes(12).toString('hex'),title:clipped(title,100),createdAt:iso(),updatedAt:iso(),projectId:clipped(projectId,120),model:clipped(model,120),draft:'',contextFiles:'',lastProposalId:null,messages:[]};
    db.threads.push(t);save();return structuredClone(t);
  }
  function get(id){return structuredClone(thread(id));}
  function draft(id,{draft,projectId,model,contextFiles}={}){
    const t=thread(id);
    if(draft!==undefined)t.draft=checkText(draft,5000);
    if(projectId!==undefined)t.projectId=clipped(projectId,120);
    if(model!==undefined)t.model=clipped(model,120);
    if(contextFiles!==undefined)t.contextFiles=clipped(contextFiles,900);
    t.updatedAt=iso();save();return structuredClone(t);
  }
  function message(id,{role,content,kind='message',jobId=null,proposalId=null}={}){
    const t=thread(id);
    if(!['user','assistant','system'].includes(role))throw new Error('Unsupported chat message role.');
    const body=checkText(content,6000).trim();if(!body)throw new Error('Empty chat message.');
    if(t.messages.length>=250)throw new Error('Chat message limit reached. No existing messages were deleted.');
    const m={id:randomBytes(8).toString('hex'),role,content:body,kind:clipped(kind,40),at:iso(),jobId:ID.test(jobId||'')?jobId:null,proposalId:ID.test(proposalId||'')?proposalId:null};
    t.messages.push(m);
    if(role==='user'&&t.title==='New engineering chat')t.title=body.replace(/\s+/g,' ').slice(0,70);
    if(proposalId)t.lastProposalId=proposalId;
    t.updatedAt=iso();save();return structuredClone(m);
  }
  function rename(id,title){const t=thread(id);t.title=checkText(title,100).trim()||t.title;t.updatedAt=iso();save();return structuredClone(t);}
  function importProposals(proposalsDir){
    // Recovery is best-effort and idempotent. Old v0.6.1 never saved chat messages;
    // only its stored proposal summaries and original instructions can be restored.
    const flag=path.join(dir,'chat-history-import-v062.complete');
    if(fs.existsSync(flag))return 0;
    let count=0;
    if(fs.existsSync(proposalsDir)){
      const files=fs.readdirSync(proposalsDir).filter(n=>/^[a-f0-9]{24}\.json$/.test(n)).slice(-100);
      const grouped=new Map();
      for(const name of files){
        try{
          const p=JSON.parse(fs.readFileSync(path.join(proposalsDir,name),'utf8'));
          if(!p.originalInstructions||!p.projectId||!p.projectPath)continue;
          const key=p.projectId;
          if(!grouped.has(key))grouped.set(key,[]);
          grouped.get(key).push(p);
        }catch{}
      }
      for(const [projectId,items] of grouped){
        if(db.threads.length>=250)break;
        const existing=db.threads.some(t=>t.projectId===projectId&&t.messages.some(m=>m.kind==='recovered_proposal'));
        if(existing)continue;
        const p=items.at(-1);
        const t=create({title:'Recovered proposals — '+path.basename(p.projectPath),projectId,model:p.model||''});
        for(const item of items.slice(0,70)){
          if(!item.originalInstructions||!ID.test(item.id||''))continue;
          message(t.id,{role:'user',content:clipped(item.originalInstructions,5000),kind:'recovered_proposal'});
          message(t.id,{role:'assistant',content:'Recovered stored proposal '+item.id+': '+clipped(item.summary,1100)+' (Previous chat messages and any earlier drafts were not saved.)',kind:'recovered_proposal',proposalId:item.id});
          count++;
        }
      }
    }
    atomic(flag,JSON.stringify({at:iso(),proposalsRecovered:count}));
    return count;
  }
  return {list,create,get,draft,message,rename,importProposals};
}
