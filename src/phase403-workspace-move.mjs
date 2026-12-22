/** TCL v0.414.0 — Phases 403–406: move a project between client workspaces.
 *
 * Reassigning a project to another client (organisation) is almost entirely clean: the project, all its
 * revisions and its build/security history move with it, and any LOCAL deployment is unaffected because
 * the Docker containers are named by project id, not by client. The one thing that does NOT move is the
 * set of CLOUD deploy credentials (GitHub/Railway/Cloudflare tokens), which the platform stores in a
 * separate, per-client vault. This module makes that explicit: it validates the move and returns a
 * plain-English summary of what moves and what deliberately stays behind, so the owner is never
 * surprised by a project that silently lost its deploy keys.
 *
 * Pure and fully tested. The pipeline applies the state change and persists it; this module only decides
 * whether a move is allowed and describes it.
 */
const hold=(message,statusCode=400)=>Object.assign(new Error(message),{statusCode});
const SLUG=/^[a-z][a-z0-9-]{2,31}$/;

/** Validate a move. Throws a holding error (with statusCode) when it is not allowed. */
export function validateMove({from,to,toExists=true}={}){
 const f=String(from||'default');
 const t=String(to||'');
 if(!SLUG.test(t))throw hold('Choose a valid destination workspace.',400);
 if(t===f)throw hold('That project is already in this workspace.',409);
 if(!toExists)throw hold('That workspace does not exist.',404);
 return {from:f,to:t};
}

/** Plain-English summary of a (validated) move: what moves with the project, what stays behind. */
export function moveSummary({title='',from='default',to='',cloudCredsInFrom=[],hasLiveLocal=false}={}){
 const staysBehind=[...new Set(cloudCredsInFrom)].filter(Boolean);
 const moved=['the project and all its revisions','its build and security history'];
 if(hasLiveLocal)moved.push('its running local deployment (unaffected — containers are per project)');
 const notice=staysBehind.length
  ? 'Cloud deploy credentials are stored per client and do not move: '+staysBehind.join(', ')+'. '
    +'If this project will deploy to the cloud from "'+to+'", re-enter those under the new workspace. '
    +'Everything else, including any local deployment, moves with the project.'
  : 'No cloud deploy credentials were set for the old workspace, so nothing is left behind. '
    +'Any local deployment is unaffected.';
 return {title:String(title||''),from:String(from),to:String(to),moved,staysBehind,notice};
}
