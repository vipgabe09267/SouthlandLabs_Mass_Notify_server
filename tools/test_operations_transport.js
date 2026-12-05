'use strict';
const assert=require('assert'),fs=require('fs'),path=require('path'),vm=require('vm');
const source=fs.readFileSync(path.join(__dirname,'../slsmassnotifyserver/views/operations.js'),'utf8');
const start=source.indexOf('async function call(action,payload){'),end=source.indexOf('\nfunction close()',start);
assert(start>=0&&end>start,'The actual operations request helper was not found.');

async function exercise(kind,action='send'){
 let deadline=null,calls=0,cleared=0,abortCount=0;
 const jobId='job_'+'a'.repeat(32);
 const payload=action==='job'?{job_id:jobId}:{message:'Private fixture'};
 const context={AbortController,URLSearchParams,Error,data:{endpoint:'/private-operations',csrf:'private-token'},
  setTimeout:(callback,delay)=>{assert.strictEqual(delay,15000);deadline=callback;return 1;},
  clearTimeout:timer=>{assert.strictEqual(timer,1);cleared++;},
  fetch:(url,options)=>{
   calls++;assert.strictEqual(url,'/private-operations');assert.strictEqual(options.credentials,'same-origin');
   assert.strictEqual(options.cache,'no-store');assert.strictEqual(options.body.get('slsmassnotifyserver_action'),action);
   assert.strictEqual(options.body.get('slsmassnotifyserver_csrf'),'private-token');
   assert.deepStrictEqual(JSON.parse(options.body.get('payload')),payload);
   const stalled=()=>new Promise((resolve,reject)=>options.signal.addEventListener('abort',()=>{abortCount++;reject(new Error('aborted'));},{once:true}));
   if(kind==='headers_hung')return stalled();
   if(kind==='network_error')return Promise.reject(new Error('Private transport unavailable.'));
   if(kind.startsWith('html_'))return Promise.resolve(new Response('<!DOCTYPE html><title>Private PBX</title>',{
    status:Number(kind.slice(5)),headers:{'Content-Type':'text/html; charset=utf-8'}
   }));
   if(kind==='bad_json')return Promise.resolve(new Response('private fragment',{headers:{'Content-Type':'application/json'}}));
   if(kind==='forbidden_json')return Promise.resolve(Response.json({success:false,message:'Group permission changed.'},{status:403}));
   if(kind==='redirect'){
    assert.strictEqual(options.redirect,'manual','Browser redirects must never resend an Operations POST.');
    assert.strictEqual(options.headers.Accept,'application/json');
    return Promise.resolve({type:'opaqueredirect',status:0,ok:false});
   }
   const result=kind==='rejected'?{success:false,message:'Recipient revoked.',errors:['No delivery admitted.']}
     :kind==='bad_errors'?{success:false,errors:'not an array'}
     :kind==='string_true'?{success:'true'}:kind==='wrong_job'?{success:true,job_id:'job_other',state:'complete'}
     :kind==='accepted'?{success:true,queued:true,job_id:jobId,state:'worker_starting'}
     :kind==='approval'?{success:true,awaiting_approval:true,state:'awaiting_approval',delivery_started:false,review_id:'review_'+'b'.repeat(32)}
     :kind==='preview'?{success:true,preview:true,delivery_started:false}
     :kind==='null'?null:kind==='array'?[]:kind==='job'?{success:false,job_id:jobId,state:'failed'}:{success:true};
   return Promise.resolve({ok:true,json:kind==='body_hung'?stalled:()=>Promise.resolve(result)});
  }};
 vm.runInNewContext(source.slice(start,end)+'\nglobalThis.invoke=call;',context,{timeout:1000});
 const request=context.invoke(action,payload).then(
  result=>({result}),failure=>({error:failure.message}));
 await new Promise(resolve=>setImmediate(resolve));
 if(kind.endsWith('_hung'))deadline();
 const {result,error}=await request;
 assert.strictEqual(calls,1,'A request was replayed automatically.');
 assert.strictEqual(cleared,1,'The request timer was retained.');
 return {result,error,abortCount};
}

(async()=>{
 assert.strictEqual((await exercise('accepted')).result.success,true);
 assert.strictEqual((await exercise('approval')).result.awaiting_approval,true);
 assert.strictEqual((await exercise('job')).result.state,'failed');
 assert.match((await exercise('bare')).error,/history/i);
 assert.match((await exercise('preview')).error,/history/i);
 assert.match((await exercise('bare','preview')).error,/recipients/i);
 assert.strictEqual((await exercise('preview','preview')).result.preview,true);
 for(const kind of ['headers_hung','body_hung']){
  const observed=await exercise(kind);assert.match(observed.error,/15 seconds.*history.*not retried/);assert.strictEqual(observed.abortCount,1);
 }
 assert.match((await exercise('rejected')).error,/Recipient revoked.*\nNo delivery admitted/);
 assert.match((await exercise('bad_errors')).error,/rejected/);
 for(const kind of ['null','array'])assert.match((await exercise(kind)).error,/invalid response/);
 assert.match((await exercise('network_error')).error,/transport unavailable/);
 assert.strictEqual((await exercise('job','job')).result.state,'failed');
 assert.match((await exercise('string_true')).error,/invalid response/i);
 assert.match((await exercise('wrong_job','job')).error,/invalid response/i);
 for(const kind of ['html_200','html_401','html_403','redirect']){
  const review=await exercise(kind,'preview');
  assert.match(review.error,/sign in again/i);
  assert.match(review.error,/review/i);
  assert.doesNotMatch(review.error,/<!DOCTYPE|Private PBX|Unexpected token/);
  const send=await exercise(kind);
  assert.match(send.error,/history/i);
  assert.doesNotMatch(send.error,/<!DOCTYPE|Private PBX|Unexpected token/);
 }
 assert.match((await exercise('forbidden_json')).error,/Group permission changed/);
 const malformed=await exercise('bad_json');
 assert.match(malformed.error,/invalid response/i);
 assert.doesNotMatch(malformed.error,/private fragment|Unexpected token/);
 console.log('Operations transport: accepted replies, header/body deadlines, no replay, rejection details, malformed replies and terminal job evidence passed.');
})().catch(error=>{console.error(error);process.exitCode=1;});
