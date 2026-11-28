import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {openStore,passwordHash} from '../src/store.js';
import {createApp} from '../src/server.js';
test('viewer receives bounded sanitized incidents without raw records, hidden-field search, exports or write access',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'viewer-incidents-')),s=openStore(dir);
 s.db.prepare('INSERT INTO users(username,password,role) VALUES(?,?,?)').run('observer',passwordHash('viewer-test-password'),'viewer');
 for(let i=0;i<24;i++)s.append('secret-actor','TRANSACTION',{amount:987654,currency:'PKR',reference:'private-invoice',requestId:'private-request',decision:i%2?'ALLOWED':'DENIED'});
 s.append('private-login','LOGIN_FAILED',{username:'private-user'});s.append('private-owner','EVIDENCE_VERIFICATION',{valid:false,issues:[{code:'private-issue'}]});s.append('private-owner','VERIFICATION',{valid:true});s.appendAudit('private-admin','SIGNER_REVOKED',{signerId:'private-key'});
 const server=createApp(s).listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));const base=`http://127.0.0.1:${server.address().port}/api/`;
 const request=(path,body,headers={})=>fetch(base+path,{method:body===undefined?'GET':'POST',headers:{'Content-Type':'application/json',...headers},body:body===undefined?undefined:JSON.stringify(body)});
 try{
  assert.equal((await request('incidents')).status,401);
  const login=await request('login',{username:'observer',password:'viewer-test-password'}),session=await login.json(),headers={Cookie:login.headers.get('set-cookie').split(';')[0],'X-CSRF-Token':session.csrf};
  const firstResponse=await request('incidents',undefined,headers);assert.equal(firstResponse.status,200);const first=await firstResponse.json();assert.equal(first.total,16);assert.equal(first.items.length,10);assert.equal(first.totalPages,2);
  const body=JSON.stringify(first);for(const marker of ['secret-actor','private-','987654','signature','hash','actors','reference','requestId','signerId'])assert(!body.includes(marker),marker);
  for(const item of first.items)assert.deepEqual(Object.keys(item).sort(),['outcome','time','type']);
  assert(first.types.includes('Transaction denied'));assert(first.types.includes('Signer revoked'));assert(!first.types.includes('LOGIN'));
  const denied=await (await request('incidents?type=Transaction%20denied&outcome=Blocked&pageSize=25',undefined,headers)).json();assert.equal(denied.total,12);assert(denied.items.every(i=>i.type==='Transaction denied'&&i.outcome==='Blocked'));
  const empty=await (await request('incidents?type=Signer%20revoked&outcome=Failed',undefined,headers)).json();assert.equal(empty.total,0);assert.equal(empty.page,1);
  const second=await (await request('incidents?page=2',undefined,headers)).json();assert.equal(second.items.length,6);
  for(const query of ['?actor=secret-actor','?q=private-invoice','?journal=transaction','?type=PRIVATE','?outcome=PRIVATE','?pageSize=101','?page=0','?page=1&page=2','?from=2026-02-31','?from=2026-11-28&to=2026-11-27'])assert.equal((await request('incidents'+query,undefined,headers)).status,400,query);
  const today=new Date().toISOString().slice(0,10);assert.equal((await (await request('incidents?from='+today+'&to='+today,undefined,headers)).json()).total,s.queryIncidents().total);
  for(const path of ['events','events/1','export','trust','settings']){const r=await request(path,undefined,headers);assert.equal(r.status,403,path);assert.deepEqual(await r.json(),{error:'ACCESS_DENIED'});}
  for(const path of ['transactions','settings','revoke','replace-signer','recover','verify','verify-evidence','mfa/setup'])assert.equal((await request(path,{},headers)).status,403,path);
 }finally{await new Promise(r=>server.close(r));s.db.close();rmSync(dir,{recursive:true,force:true});}
});
