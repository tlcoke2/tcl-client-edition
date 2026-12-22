/** TCL v0.78.1 — strict, cross-version Node test-report parsing.
 * Test runner exit status is checked by the caller. Parsing can never turn a
 * missing/incomplete summary, a skipped test, or an actual failure into PASS.
 */
export function nodeTestArguments(testList=null){
 return testList
   ? ['--test','--test-reporter=tap',...testList]
   : ['--test','--test-reporter=tap','--test-concurrency=2'];
}
export function assertPassingNodeTestReport(output){
 const text=String(output??'').replace(/\x1b\[[0-9;]*m/g,'');
 const field=(key)=>{
  const pattern=new RegExp('^\\s*(?:#|ℹ)\\s+'+key+'\\s+(\\d+)\\s*$','gm');
  let match,last=null;
  while((match=pattern.exec(text))!==null)last=Number(match[1]);
  return last;
 };
 const result={total:field('tests'),passed:field('pass'),failed:field('fail'),
   cancelled:field('cancelled'),skipped:field('skipped'),todo:field('todo')};
 const missing=Object.entries(result).filter(([,v])=>v===null).map(([k])=>k);
 if(missing.length)throw Error('Incomplete Node test summary (missing: '+missing.join(', ')+').');
 if(result.total<1||result.passed!==result.total||result.failed!==0||
     result.cancelled!==0||result.skipped!==0||result.todo!==0)
   throw Error('Node test gates HOLD: '+JSON.stringify(result));
 return result;
}
