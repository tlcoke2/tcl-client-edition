/** Advisory-only generated implementation completeness heuristic.
 * A preliminary signal, not evidence of correctness, coverage or security.
 */
export function scanImplementationPlaceholders(proposal){
  if(!proposal||!Array.isArray(proposal.changes))return [];
  const findings=[];
  for(const change of proposal.changes){
    if(!change||typeof change.content!=='string'||!/(?:^|\/)(?:src|lib)\/.*\.(?:mjs|cjs|js|ts|tsx|jsx)$/.test(change.path))continue;
    const text=change.content;
    const patterns=[
      {rule:'PLACEHOLDER_COMMENT',pattern:/\b(?:TODO|FIXME|implementation (?:to|for)|not implemented|implement (?:this|later)|placeholder function)\b/gi},
      {rule:'EMPTY_FUNCTION_BODY',pattern:/\b(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{\s*(?:\/\/[^\n]*\n\s*)?(?:\/\*[\s\S]{0,150}?\*\/\s*)?\}/g},
      {rule:'UNIMPLEMENTED_THROW',pattern:/\bthrow\s+new\s+Error\s*\(\s*['"`]Not\s+implemented/i}
    ];
    for(const {rule,pattern} of patterns){let match;while((match=pattern.exec(text)) && findings.length<15){const line=text.slice(0,match.index).split('\n').length;findings.push({path:change.path,line,rule});if(!pattern.global)break;}}
  }
  return findings;
}
