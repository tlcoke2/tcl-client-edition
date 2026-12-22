/** TCL v0.582.0 — Phases 571–582 (R36): client team management.
 *
 * A client can invite and manage users within their OWN workspace only. The server forces every invited
 * user to role `client` in the caller's own orgId — role and workspace can never be set from the request —
 * and management (list/remove) is restricted to client members of the caller's own workspace. Pure helpers
 * for validation, the safe projection, and the manage-scope check; persistence is the identity store.
 */
const USERNAME=/^[a-z][a-z0-9._-]{2,31}$/;

/** Validate an invite. Pure. The identity store re-validates authoritatively on create. */
export function validateTeamInvite({username,displayName}={}){
 const username_=String(username||'').trim().toLowerCase();
 const displayName_=String(displayName||'').trim().slice(0,60);
 const problems=[];
 if(!USERNAME.test(username_))problems.push('a username of 3–32 characters starting with a letter (letters, digits, dot, dash, underscore)');
 if(displayName_.length<1)problems.push('a display name');
 return {ok:problems.length===0,problems,username:username_,displayName:displayName_};
}

/** The safe projection a client may see of a teammate. */
export function memberView(u){return {id:u.id,username:u.username,displayName:u.displayName,disabled:!!u.disabled};}

/** May the actor manage this target? Only a client member of the actor's own workspace, and not themselves. */
export function canManage(target,actorOrgId,actorId){
 return !!target&&(target.orgId||'default')===actorOrgId&&target.role==='client'&&target.id!==actorId;
}
