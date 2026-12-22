/** TCL v0.282.0 — Phases 271–274: your logo and photos.
 *
 * People upload images (PNG, JPEG, WebP, GIF) to a project's media library. The files are
 * platform-owned, like tokens.css: they are checked here, never written by an AI, and added to the
 * app at build time under /media/<name>. The AI only sees each image's name, description and size,
 * and uses them in <img src="/media/…" alt="…">.
 *
 * Checks: the real file type is read from the file's first bytes (the extension is ignored); SVG is
 * refused because it can carry scripts; size and count limits; and hidden metadata — camera details
 * and GPS location (EXIF, XMP, IPTC, PNG text chunks) — is removed before the file is stored, so a
 * published photo does not reveal where it was taken.
 */
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {writeFileAtomic} from './phase208-reliability.mjs';

const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const sha=b=>createHash('sha256').update(b).digest('hex');
export const MEDIA_LIMITS=Object.freeze({fileBytes:3*1024*1024,files:30,totalBytes:40*1024*1024,maxSide:12000});
const TYPES={png:'image/png',jpg:'image/jpeg',webp:'image/webp',gif:'image/gif'};
export const MEDIA_TYPES=TYPES;

/** File type from its first bytes. */
export function sniff(buf){
 if(buf.length>=8&&buf.subarray(0,8).equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a])))return 'png';
 if(buf.length>=3&&buf[0]===0xff&&buf[1]===0xd8&&buf[2]===0xff)return 'jpg';
 if(buf.length>=12&&buf.toString('latin1',0,4)==='RIFF'&&buf.toString('latin1',8,12)==='WEBP')return 'webp';
 if(buf.length>=6&&/^GIF8[79]a$/.test(buf.toString('latin1',0,6)))return 'gif';
 return null;
}
/** Width and height, or null if the file is malformed. */
export function dimensions(buf,type){
 try{
  if(type==='png')return buf.toString('latin1',12,16)==='IHDR'?{width:buf.readUInt32BE(16),height:buf.readUInt32BE(20)}:null;
  if(type==='gif')return {width:buf.readUInt16LE(6),height:buf.readUInt16LE(8)};
  if(type==='jpg'){let i=2;while(i+9<buf.length){if(buf[i]!==0xff){i++;continue}const m=buf[i+1];
    if(m===0xd8||m===0x01||(m>=0xd0&&m<=0xd7)){i+=2;continue}
    const len=buf.readUInt16BE(i+2);if(len<2)return null;
    if((m>=0xc0&&m<=0xcf)&&m!==0xc4&&m!==0xc8&&m!==0xcc)return {height:buf.readUInt16BE(i+5),width:buf.readUInt16BE(i+7)};
    i+=2+len}return null}
  if(type==='webp'){const c=buf.toString('latin1',12,16);
   if(c==='VP8X')return {width:1+buf.readUIntLE(24,3),height:1+buf.readUIntLE(27,3)};
   if(c==='VP8 ')return {width:buf.readUInt16LE(26)&0x3fff,height:buf.readUInt16LE(28)&0x3fff};
   if(c==='VP8L'){const b=buf.readUInt32LE(21);return {width:1+(b&0x3fff),height:1+((b>>14)&0x3fff)}}
   return null}
 }catch{return null}
 return null;
}
function exifOrientation(b){try{if(b.toString('latin1',0,6)!=='Exif\0\0')return null;const t=b.subarray(6);const le=t.toString('latin1',0,2)==='II';
 const u16=o=>le?t.readUInt16LE(o):t.readUInt16BE(o),u32=o=>le?t.readUInt32LE(o):t.readUInt32BE(o);const ifd=u32(4);const n=u16(ifd);
 for(let k=0;k<n;k++){const e=ifd+2+k*12;if(u16(e)===0x0112){const v=u16(e+8);return v>=1&&v<=8?v:null}}}catch{}return null}
function orientationSegment(o){const t=Buffer.alloc(26);t.write('II*\0',0,'latin1');t.writeUInt32LE(8,4);t.writeUInt16LE(1,8);t.writeUInt16LE(0x0112,10);t.writeUInt16LE(3,12);t.writeUInt32LE(1,14);t.writeUInt16LE(o,18);t.writeUInt32LE(0,22);
 const body=Buffer.concat([Buffer.from('Exif\0\0','latin1'),t]);const h=Buffer.from([0xff,0xe1,0,0]);h.writeUInt16BE(body.length+2,2);return Buffer.concat([h,body])}
/** Remove camera, location and text metadata. Returns {buf, removed:[...]} */
export function stripMetadata(buf,type){
 const removed=[];
 if(type==='jpg'){const out=[buf.subarray(0,2)];let i=2;let orientationKept=false;
  while(i+4<=buf.length){
   if(buf[i]!==0xff)throw hold('The JPEG file is damaged.',422);
   const m=buf[i+1];
   if(m===0xda){out.push(buf.subarray(i));i=buf.length;break} // start of image data: copy the rest
   if(m===0xd9){out.push(buf.subarray(i,i+2));i+=2;break}
   const len=buf.readUInt16BE(i+2);if(len<2||i+2+len>buf.length)throw hold('The JPEG file is damaged.',422);
   const seg=buf.subarray(i,i+2+len);
   // APP1 = EXIF/XMP (camera, GPS), APP13 = IPTC/Photoshop, COM = comments. APP0 (JFIF) and APP2 (colour profile) are kept.
   if(m===0xe1||m===0xed||m===0xfe||(m>=0xe3&&m<=0xef&&m!==0xee)){removed.push(m===0xe1?'EXIF/XMP (camera and location)':m===0xed?'IPTC':m===0xfe?'comment':'APP'+(m-0xe0))
    // Phone photos store "which way up" in EXIF. Keep only that one value so portraits are not shown sideways.
    if(m===0xe1&&!orientationKept){const o=exifOrientation(seg.subarray(4));if(o&&o!==1){out.push(orientationSegment(o));orientationKept=true}}}
   else out.push(seg);
   i+=2+len}
  return {buf:Buffer.concat(out),removed:[...new Set(removed)]}}
 if(type==='png'){const out=[buf.subarray(0,8)];let i=8;
  while(i+12<=buf.length){const len=buf.readUInt32BE(i);const t=buf.toString('latin1',i+4,i+8);const end=i+12+len;if(end>buf.length)throw hold('The PNG file is damaged.',422);
   if(['eXIf','tEXt','iTXt','zTXt','tIME'].includes(t))removed.push(t==='eXIf'?'EXIF (camera and location)':'text '+t);else out.push(buf.subarray(i,end));
   i=end;if(t==='IEND')break}
  return {buf:Buffer.concat(out),removed:[...new Set(removed)]}}
 if(type==='webp'){const chunks=[];let i=12;let flagsAt=-1;
  while(i+8<=buf.length){const t=buf.toString('latin1',i,i+4);const len=buf.readUInt32LE(i+4);const end=i+8+len+(len&1);if(i+8+len>buf.length)throw hold('The WebP file is damaged.',422);
   if(t==='EXIF'||t==='XMP '){removed.push(t==='EXIF'?'EXIF (camera and location)':'XMP')}else{if(t==='VP8X')flagsAt=chunks.reduce((a,c)=>a+c.length,0)+8;chunks.push(buf.subarray(i,Math.min(end,buf.length)))}
   i=end}
  const body=Buffer.concat(chunks);if(flagsAt>=0&&removed.length)body[flagsAt]&=~0x0c; // clear the EXIF and XMP flags
  const head=Buffer.alloc(12);head.write('RIFF',0,'latin1');head.writeUInt32LE(4+body.length,4);head.write('WEBP',8,'latin1');
  return {buf:Buffer.concat([head,body]),removed}}
 return {buf,removed}; // GIF: comment blocks are harmless and rare
}
/** A safe, readable file name: "Our Logo (final).PNG" → "our-logo-final.png". */
export function mediaName(original,type,taken=new Set()){
 const stem=String(original||'image').replace(/\.[A-Za-z0-9]{1,5}$/,'').normalize('NFKD').replace(/[^\w\s-]/g,'').trim().toLowerCase().replace(/[\s_]+/g,'-').replace(/-+/g,'-').replace(/^-|-$/g,'').slice(0,40)||'image';
 const safe=/^(?:tcl|tokens|index|media)$/.test(stem)?'image-'+stem:stem;
 let n=safe+'.'+type,i=2;while(taken.has(n))n=safe+'-'+(i++)+'.'+type;return n;
}

export function openMediaLibrary(privateDir){
 const root=path.join(privateDir,'ship-media');
 const dirOf=id=>{if(!/^[a-f0-9]{24}$/.test(String(id)))throw hold('Unknown project.',404);return path.join(root,id)};
 const indexFile=id=>path.join(dirOf(id),'index.json');
 const read=id=>{try{return JSON.parse(fs.readFileSync(indexFile(id),'utf8')).items||[]}catch{return []}};
 const write=(id,items)=>{fs.mkdirSync(dirOf(id),{recursive:true,mode:0o700});writeFileAtomic(indexFile(id),JSON.stringify({items},null,1))};
 const fileOf=(id,item)=>path.join(dirOf(id),item.sha256+'.'+item.type);
 function list(id){return read(id).map(x=>({...x,url:'/media/'+x.name}))}
 function add(id,{name,description='',data}){
  const raw=Buffer.isBuffer(data)?data:Buffer.from(String(data||'').replace(/^data:[^,]*,/,''),'base64');
  if(!raw.length)throw hold('The file is empty.',400);
  if(raw.length>MEDIA_LIMITS.fileBytes)throw hold('Images can be up to '+MEDIA_LIMITS.fileBytes/1024/1024+' MB. Make it smaller (for example 2000 pixels wide) and try again.',413);
  const type=sniff(raw);
  if(!type)throw hold(/<svg|<\?xml/i.test(raw.subarray(0,200).toString('utf8'))?'SVG images are not accepted because they can contain scripts. Save it as PNG instead.':'Only PNG, JPEG, WebP and GIF images are accepted.',415);
  const dim=dimensions(raw,type);if(!dim||!dim.width||!dim.height)throw hold('The image file looks damaged.',422);
  if(dim.width>MEDIA_LIMITS.maxSide||dim.height>MEDIA_LIMITS.maxSide)throw hold('The image is too large ('+dim.width+'×'+dim.height+').',413);
  const {buf,removed}=stripMetadata(raw,type);if(sniff(buf)!==type)throw hold('The image file looks damaged.',422);
  const items=read(id);
  if(items.length>=MEDIA_LIMITS.files)throw hold('A project can have up to '+MEDIA_LIMITS.files+' images. Remove one first.',409);
  if(items.reduce((a,x)=>a+x.bytes,0)+buf.length>MEDIA_LIMITS.totalBytes)throw hold('This project’s images would be over '+MEDIA_LIMITS.totalBytes/1024/1024+' MB in total.',413);
  const h=sha(buf);const dup=items.find(x=>x.sha256===h);if(dup)return {...dup,url:'/media/'+dup.name,duplicate:true};
  const item={name:mediaName(name,type,new Set(items.map(x=>x.name))),type,mime:TYPES[type],bytes:buf.length,width:dim.width,height:dim.height,sha256:h,
   description:String(description||'').replace(/[\u0000-\u001f<>]/g,' ').replace(/\s+/g,' ').trim().slice(0,160)||null,metadataRemoved:removed,addedAt:new Date().toISOString()};
  fs.mkdirSync(dirOf(id),{recursive:true,mode:0o700});fs.writeFileSync(fileOf(id,item),buf,{mode:0o600});
  write(id,[...items,item]);return {...item,url:'/media/'+item.name};
 }
 function describe(id,name,description){const items=read(id);const it=items.find(x=>x.name===name);if(!it)throw hold('Unknown image.',404);
  it.description=String(description||'').replace(/[\u0000-\u001f<>]/g,' ').replace(/\s+/g,' ').trim().slice(0,160)||null;write(id,items);return it}
 function remove(id,name,{inUse=[]}={}){const items=read(id);const it=items.find(x=>x.name===name);if(!it)throw hold('Unknown image.',404);
  if(inUse.includes(name))throw hold('“'+name+'” is used by the version that is online. Ask for a change that stops using it first, then remove it.',409);
  write(id,items.filter(x=>x!==it));try{if(!read(id).some(x=>x.sha256===it.sha256))fs.rmSync(fileOf(id,it),{force:true})}catch{}return {removed:name}}
 function bytes(id,name){const it=read(id).find(x=>x.name===name);if(!it)throw hold('Unknown image.',404);const b=fs.readFileSync(fileOf(id,it));if(sha(b)!==it.sha256)throw hold('Image integrity check failed.',500);return {item:it,buf:b}}
 /** For the build: [{name,file}] — runtimes copy these into the app as /media/<name>. */
 function forBuild(id){return read(id).map(x=>({name:x.name,file:fileOf(id,x),sha256:x.sha256}))}
 function fingerprint(id){return sha(JSON.stringify(read(id).map(x=>[x.name,x.sha256]).sort()))}
 /** Prompt text: what the AI may use. */
 function promptFor(id){const it=read(id);if(!it.length)return '';
  return 'IMAGES YOU MAY USE (uploaded by the owner; served at these exact paths; never create files under media/):\n'+it.map(x=>'- /media/'+x.name+' — '+(x.description||'no description')+' ('+x.width+'×'+x.height+')').join('\n')+
   '\nUse <img src="/media/NAME" alt="…" width="W" height="H" loading="lazy"> with a meaningful alt text taken from the description. Use only these images; do not invent image paths.';}
 function forget(id){try{fs.rmSync(dirOf(id),{recursive:true,force:true})}catch{}}
 return {list,add,describe,remove,bytes,forBuild,fingerprint,promptFor,forget};
}
/** Image names referenced by a revision's files (so an image in use is not deleted). */
export function mediaInUse(files,names){const text=Object.values(files||{}).join('\n');return names.filter(n=>new RegExp('(?:^|[^A-Za-z0-9_.-])media/'+n.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'(?![A-Za-z0-9_.-])').test(text))}
/** Copy media into a staged app tree. `prefix` is the profile's public folder. */
export function mediaFiles(media,prefix){const out={};for(const m of media||[]){if(!/^[a-z0-9][a-z0-9-]{0,50}\.(?:png|jpg|webp|gif)$/.test(m.name))continue;out[prefix+'media/'+m.name]=fs.readFileSync(m.file)}return out}
