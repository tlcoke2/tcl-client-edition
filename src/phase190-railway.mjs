/** TCL v0.198.0 — Phase 190: Railway connector (public GraphQL API).
 * Approved service deployments of an exact GitHub commit, environment variable
 * configuration, deployment status, health-check path, domains and rollback.
 * Before any write, `preflight()` introspects the live schema and refuses to run
 * if an operation or input field TCL depends on is missing — so an API change
 * becomes a clear HOLD instead of a half-applied deployment.
 */
const hold=(message,statusCode=409)=>Object.assign(new Error(message),{statusCode});
const ENDPOINT='https://backboard.railway.com/graphql/v2';
export const RID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const OK_STATES=new Set(['SUCCESS','SLEEPING']);
export const FAIL_STATES=new Set(['FAILED','CRASHED','REMOVED','SKIPPED']);
/** Operations and input fields the pipeline relies on (checked by preflight). */
export const CONTRACT=Object.freeze({
 queries:['project','deployment','deployments','domains'],
 mutations:['variableCollectionUpsert','serviceInstanceDeployV2','deploymentRollback','serviceDomainCreate','customDomainCreate','serviceInstanceUpdate'],
 inputs:{VariableCollectionUpsertInput:['projectId','environmentId','serviceId','variables','skipDeploys'],ServiceInstanceUpdateInput:['healthcheckPath'],
  CustomDomainCreateInput:['domain','environmentId','projectId','serviceId'],ServiceDomainCreateInput:['environmentId','serviceId']}
});
export const Q=Object.freeze({
 introspect:`query TclPreflight{__schema{queryType{fields{name}}mutationType{fields{name}}}${Object.keys(CONTRACT.inputs).map((t,i)=>` t${i}:__type(name:"${t}"){inputFields{name}}`).join('')}}`,
 project:`query TclProject($id:String!){project(id:$id){id name environments{edges{node{id name}}}services{edges{node{id name}}}}}`,
 deployment:`query TclDeployment($id:String!){deployment(id:$id){id status staticUrl createdAt}}`,
 deployments:`query TclDeployments($input:DeploymentListInput!){deployments(first:20,input:$input){edges{node{id status createdAt staticUrl}}}}`,
 domains:`query TclDomains($projectId:String!,$environmentId:String!,$serviceId:String!){domains(projectId:$projectId,environmentId:$environmentId,serviceId:$serviceId){serviceDomains{domain}customDomains{domain status{dnsRecords{hostlabel fqdn recordType requiredValue status}}}}}`,
 upsertVars:`mutation TclVars($input:VariableCollectionUpsertInput!){variableCollectionUpsert(input:$input)}`,
 deploy:`mutation TclDeploy($serviceId:String!,$environmentId:String!,$commitSha:String!){serviceInstanceDeployV2(serviceId:$serviceId,environmentId:$environmentId,commitSha:$commitSha)}`,
 rollback:`mutation TclRollback($id:String!){deploymentRollback(id:$id)}`,
 serviceDomain:`mutation TclServiceDomain($input:ServiceDomainCreateInput!){serviceDomainCreate(input:$input){id domain}}`,
 customDomain:`mutation TclCustomDomain($input:CustomDomainCreateInput!){customDomainCreate(input:$input){id domain status{dnsRecords{hostlabel fqdn recordType requiredValue status}}}}`,
 instance:`mutation TclInstance($serviceId:String!,$environmentId:String!,$input:ServiceInstanceUpdateInput!){serviceInstanceUpdate(serviceId:$serviceId,environmentId:$environmentId,input:$input)}`
});
const VAR_NAME=/^[A-Z][A-Z0-9_]{0,63}$/;

export function createRailway({http,getToken,projectId,serviceId}){
 for(const [k,v] of Object.entries({projectId,serviceId}))if(!RID.test(String(v||'')))throw hold('Railway '+k+' must be a Railway ID (UUID).',400);
 const token=()=>{const t=getToken('railway');if(!t)throw hold('Railway token is not configured. Run: node Manage-TCL-Deploy-Keys.mjs railway store');return t};
 async function gql(query,variables={}){
  const r=await http.request('railway',ENDPOINT,{method:'POST',body:{query,variables},token:token(),retries:query.startsWith('query')?2:0});
  if(r.json?.errors?.length)throw hold('Railway: '+String(r.json.errors.map(e=>e.message).join('; ')).slice(0,240),502);
  return r.json?.data||{};
 }
 const envOk=e=>{if(!RID.test(String(e||'')))throw hold('Railway environment ID is not valid.',400);return e};
 async function preflight(){
  const d=await gql(Q.introspect);
  const qs=new Set((d.__schema?.queryType?.fields||[]).map(f=>f.name)),ms=new Set((d.__schema?.mutationType?.fields||[]).map(f=>f.name));
  const missing=[...CONTRACT.queries.filter(q=>!qs.has(q)).map(q=>'query '+q),...CONTRACT.mutations.filter(m=>!ms.has(m)).map(m=>'mutation '+m)];
  Object.entries(CONTRACT.inputs).forEach(([t,fields],i)=>{const have=new Set((d['t'+i]?.inputFields||[]).map(f=>f.name));for(const f of fields)if(!have.has(f))missing.push(t+'.'+f)});
  return {ok:!missing.length,missing,checked:CONTRACT.queries.length+CONTRACT.mutations.length+Object.values(CONTRACT.inputs).flat().length};
 }
 async function project(){
  const d=await gql(Q.project,{id:projectId});if(!d.project)throw hold('Railway project not found or not visible to this token.',404);
  const envs=(d.project.environments?.edges||[]).map(e=>({id:e.node.id,name:e.node.name}));
  const services=(d.project.services?.edges||[]).map(e=>({id:e.node.id,name:e.node.name}));
  return {id:d.project.id,name:d.project.name,environments:envs,services,serviceFound:services.some(s=>s.id===serviceId)};
 }
 /** Sets variables without triggering a deployment. Values are never read back. */
 async function setVariables(environmentId,vars){
  envOk(environmentId);const clean={};
  for(const [k,v] of Object.entries(vars||{})){if(!VAR_NAME.test(k))throw hold('Invalid variable name '+String(k).slice(0,40),400);if(typeof v!=='string'||v.length>32_768)throw hold('Invalid value for '+k,400);clean[k]=v}
  await gql(Q.upsertVars,{input:{projectId,environmentId,serviceId,variables:clean,skipDeploys:true}});
  return {set:Object.keys(clean).sort()};
 }
 async function setHealthcheck(environmentId,path='/health'){envOk(environmentId);await gql(Q.instance,{serviceId,environmentId,input:{healthcheckPath:path}});return {healthcheckPath:path}}
 async function deploy(environmentId,commitSha){
  envOk(environmentId);if(!/^[a-f0-9]{40}$/.test(commitSha))throw hold('Invalid commit.',400);
  const d=await gql(Q.deploy,{serviceId,environmentId,commitSha});const id=d.serviceInstanceDeployV2;
  if(!RID.test(String(id||'')))throw hold('Railway did not return a deployment ID.',502);return {deploymentId:id};
 }
 async function deployment(id){if(!RID.test(String(id||'')))throw hold('Invalid deployment ID.',400);const d=await gql(Q.deployment,{id});if(!d.deployment)throw hold('Deployment not found.',404);return d.deployment}
 async function deployments(environmentId){envOk(environmentId);const d=await gql(Q.deployments,{input:{projectId,environmentId,serviceId}});return (d.deployments?.edges||[]).map(e=>e.node)}
 /** Polls until the deployment succeeds or fails. */
 async function waitFor(id,{timeoutMs=20*60_000,intervalMs=5000,sleep=ms=>new Promise(r=>setTimeout(r,ms)),onStatus=()=>{}}={}){
  const until=Date.now()+timeoutMs;let last=null;
  for(;;){const d=await deployment(id);if(d.status!==last){last=d.status;onStatus(d.status)}
   if(OK_STATES.has(d.status))return {ok:true,status:d.status,staticUrl:d.staticUrl||null};
   if(FAIL_STATES.has(d.status))return {ok:false,status:d.status};
   if(Date.now()>until)return {ok:false,status:'TIMEOUT'};
   await sleep(intervalMs)}
 }
 async function rollback(id){if(!RID.test(String(id||'')))throw hold('Invalid deployment ID.',400);const d=await gql(Q.rollback,{id});if(d.deploymentRollback===false)throw hold('Railway refused the rollback.',502);return {rolledBackTo:id}}
 async function domains(environmentId){envOk(environmentId);const d=await gql(Q.domains,{projectId,environmentId,serviceId});
  return {serviceDomains:(d.domains?.serviceDomains||[]).map(x=>x.domain),customDomains:(d.domains?.customDomains||[]).map(x=>({domain:x.domain,dnsRecords:x.status?.dnsRecords||[]}))}}
 async function ensureServiceDomain(environmentId){const have=await domains(environmentId);if(have.serviceDomains[0])return {domain:have.serviceDomains[0],created:false};
  const d=await gql(Q.serviceDomain,{input:{environmentId,serviceId}});return {domain:d.serviceDomainCreate?.domain,created:true}}
 async function addCustomDomain(environmentId,domain){envOk(environmentId);const have=await domains(environmentId);const ex=have.customDomains.find(c=>c.domain===domain);if(ex)return {...ex,created:false};
  const d=await gql(Q.customDomain,{input:{domain,environmentId,projectId,serviceId}});return {domain:d.customDomainCreate?.domain,dnsRecords:d.customDomainCreate?.status?.dnsRecords||[],created:true}}
 return {projectId,serviceId,preflight,project,setVariables,setHealthcheck,deploy,deployment,deployments,waitFor,rollback,domains,ensureServiceDomain,addCustomDomain};
}
