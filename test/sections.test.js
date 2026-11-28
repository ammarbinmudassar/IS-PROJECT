import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openStore,passwordHash} from '../src/store.js';
import {verifyEvidence,signature} from '../src/security.js';
import {compactEvidence} from '../src/formats.js';
import {createApp} from '../src/server.js';
import {enrollMfa} from './mfa-helper.mjs';
function setup(){const dir=mkdtempSync(join(tmpdir(),'journal-sections-')),s=openStore(dir);for(let i=0;i<4;i++)s.append('analyst','TRANSACTION',{amount:100+i,currency:'PKR'});return {dir,s};}
test('replacement sections verify independently while full history retains pending trust; scoped tampering is identified by global event number',()=>{
 const {dir,s}=setup();try{
  const old=s.trust.keyStatus.body.currentSignerId,before=JSON.stringify(s.events());s.revoke('administrator');s.replaceSigner('administrator');const current=s.trust.keyStatus.body.currentSignerId;
  assert.equal(JSON.stringify(s.events()),before);assert.equal(s.sections().find(k=>k.id===old).trustState,'pending_review');assert.equal(verifyEvidence(s.bundle(current),s.trust).valid,true);
  const added=s.append('analyst','TRANSACTION',{amount:500,currency:'PKR'}),report=s.bundle(current);assert.equal(report.events.length,1);assert.equal(report.events[0].body.sequence,5);assert.equal(verifyEvidence(compactEvidence(report),s.exportTrust()).valid,true);assert.equal(verifyEvidence(s.bundle(),s.trust).trusted,false);
  const changed=structuredClone(report);changed.events[0].body.data.amount=999;assert(verifyEvidence(changed,s.trust).issues.some(i=>i.code==='CONTENT_ALTERED'&&i.sequence===added.body.sequence));
  const path=s.db.prepare('SELECT key_file FROM signing_keys WHERE key_id=?').get(current).key_file,key=JSON.parse(readFileSync(join(dir,path),'utf8'));
  const fake=structuredClone(report);fake.checkpoint.body.startSequence=6;fake.checkpoint.signature=signature(fake.checkpoint.body,key.privateKey);assert(verifyEvidence(fake,s.trust).issues.some(i=>i.code==='SECTION_MISMATCH'));
  assert(verifyEvidence(report,s.trust,s.bundle().checkpoint).issues.some(i=>i.code==='CHECKPOINT_SCOPE_MISMATCH'));
 }finally{s.db.close();rmSync(dir,{recursive:true,force:true});}
});
test('admin investigation attests a frozen section, preserves revoked keys and receipts, and reports the trust basis',()=>{
 const {dir,s}=setup();try{
  const old=s.trust.keyStatus.body.currentSignerId;s.revoke('administrator');const frozen=s.bundle(old),before=JSON.stringify(s.events());s.replaceSigner('administrator');s.append('analyst','TRANSACTION',{amount:700});
  const cert=s.reviewSection('administrator',old,'Compared original receipts and account records','CASE-001');assert.equal(cert.body.basis,'ADMIN_INVESTIGATION');assert.equal(s.sections().find(k=>k.id===old).trustState,'admin_reviewed');assert.equal(s.trust.keyStatus.body.keys.find(k=>k.id===old).status,'revoked');
  const checked=verifyEvidence(frozen,s.trust);assert.equal(checked.valid,true);assert.equal(checked.trustBasis,'admin_review');assert.equal(checked.reviewedSections[0].reference,'CASE-001');assert.equal(verifyEvidence(s.bundle(),s.trust).valid,true);assert.equal(JSON.stringify(s.events().slice(0,4)),before);
  assert.throws(()=>s.reviewSection('administrator',old,'again','CASE-002'),{code:'SECTION_ALREADY_REVIEWED'});assert.throws(()=>s.db.prepare('DELETE FROM section_reviews').run());assert.throws(()=>s.db.prepare('UPDATE journal_sections SET head=? WHERE signer_id=?').run('f'.repeat(64),old));
  const changed=structuredClone(frozen);changed.events[0].body.data.amount=900;assert.equal(verifyEvidence(changed,s.trust).valid,false);
  const editedTrust=structuredClone(s.trust);editedTrust.keyStatus.body.reviews[0].body.reason='forged approval';assert.equal(verifyEvidence(frozen,editedTrust).valid,false);
  const forgedCertificate=structuredClone(s.trust),oldKeys=JSON.parse(readFileSync(join(dir,'keys.json'),'utf8')),auditKeys=JSON.parse(readFileSync(join(dir,'audit-keys.json'),'utf8'));forgedCertificate.keyStatus.body.reviews[0].signature=signature(forgedCertificate.keyStatus.body.reviews[0].body,oldKeys.signer.privateKey);forgedCertificate.keyStatus.signature=signature(forgedCertificate.keyStatus.body,auditKeys.privateKey);assert.equal(verifyEvidence(frozen,forgedCertificate).trusted,false);
  const reopen=openStore(dir);assert.equal(verifyEvidence(reopen.bundle(old),reopen.trust).trustBasis,'admin_review');reopen.db.close();
 }finally{s.db.close();rmSync(dir,{recursive:true,force:true});}
});
test('review refuses damaged history, active/empty sections, and cannot approve snapshots that omit the reviewed anchor',()=>{
 const {dir,s}=setup();try{
  const old=s.trust.keyStatus.body.currentSignerId,early=s.bundle(old);assert.throws(()=>s.reviewSection('admin',old,'review','CASE'),{code:'SECTION_NOT_REVOKED'});s.append('analyst','TRANSACTION',{amount:300});s.revoke('admin');s.reviewSection('admin',old,'review completed','CASE-003');assert.equal(verifyEvidence(early,s.trust).trusted,false);
  s.replaceSigner('admin');const fresh=s.trust.keyStatus.body.currentSignerId;s.revoke('admin');assert.throws(()=>s.reviewSection('admin',fresh,'review','CASE'),{code:'EMPTY_SECTION'});
  s.replaceSigner('admin');s.append('analyst','TRANSACTION',{amount:400});const damaged=s.trust.keyStatus.body.currentSignerId;s.revoke('admin');s.db.exec('DROP TRIGGER no_event_update');const row=s.events().at(-1);row.body.data.amount=999;s.db.prepare('UPDATE events SET event=? WHERE sequence=?').run(JSON.stringify(row),row.body.sequence);
  assert.throws(()=>s.reviewSection('admin',damaged,'review','CASE-004'),{code:'SECTION_INTEGRITY_FAILED'});
 }finally{s.db.close();rmSync(dir,{recursive:true,force:true});}
});
test('section review is admin/MFA/CSRF protected; scoped exports are available to authenticated operators only',async()=>{
 const {dir,s}=setup();for(const role of ['admin','operator','viewer'])s.db.prepare('INSERT INTO users(username,password,role) VALUES(?,?,?)').run(role,passwordHash('sections-test-password'),role);
 const server=createApp(s).listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));const base=`http://127.0.0.1:${server.address().port}/api/`;
 const request=(path,body,headers={})=>fetch(base+path,{method:body===undefined?'GET':'POST',headers:{'Content-Type':'application/json',...headers},body:body===undefined?undefined:JSON.stringify(body)});
 const login=async role=>{const r=await request('login',{username:role,password:'sections-test-password'}),body=await r.json(),headers={Cookie:r.headers.get('set-cookie').split(';')[0],'X-CSRF-Token':body.csrf};return role==='viewer'?{headers} :enrollMfa(request,headers);};
 try{
  const admin=await login('admin'),operator=await login('operator'),viewer=await login('viewer'),id=s.trust.keyStatus.body.currentSignerId;s.revoke('admin');s.replaceSigner('admin');s.append('operator','TRANSACTION',{amount:800});
  assert.equal((await request('sections')).status,401);assert.equal((await request('sections',undefined,viewer.headers)).status,403);assert.equal((await request('sections',undefined,operator.headers)).status,200);
  const input={sectionId:id,reason:'Compared receipts with independent records',reference:'CASE-005',confirmation:'TRUST_SECTION',investigated:true};
  assert.equal((await request('sections/review',input,operator.headers)).status,403);assert.equal((await request('sections/review',input,{...admin.headers,'X-CSRF-Token':'wrong'})).status,403);assert.equal((await request('sections/review',input,admin.headers)).status,401);
  const proof=()=>({password:'sections-test-password',code:admin.codes.pop()});assert.equal((await request('sections/review',{...input,reason:'',...proof()},admin.headers)).status,400);const approved=await request('sections/review',{...input,...proof()},admin.headers);assert.equal(approved.status,200);
  assert.equal((await (await request('verify',{scope:'current'},operator.headers)).json()).valid,true);
  const current=await (await request('export?scope=current',undefined,operator.headers)).json();assert.equal(current.checkpoint.body.scope,'section');assert.equal(verifyEvidence(current,s.trust).valid,true);assert(current.events.length>=1);assert(current.events.every(e=>e.body.signerId===s.trust.keyStatus.body.currentSignerId));
  const old=await (await request('export?scope=section&sectionId='+id,undefined,operator.headers)).json();assert.equal(verifyEvidence(old,s.trust).trustBasis,'admin_review');
  for(const query of ['scope=invalid','scope=current&sectionId='+id,'scope=section','scope=all&actor=admin'])assert.equal((await request('export?'+query,undefined,operator.headers)).status,400);
 }finally{await new Promise(r=>server.close(r));s.db.close();rmSync(dir,{recursive:true,force:true});}
});
