import {enrollMfa} from './mfa-helper.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {openStore,passwordHash} from '../src/store.js';
import {createApp} from '../src/server.js';
import {verifyEvidence,STATUS_MAX_AGE_MS,signature,makeEvent,keyId} from '../src/security.js';
const temporary=()=>mkdtempSync(join(tmpdir(),'journal-recovery-'));

test('revocation preserves mathematical integrity but removes trust from earlier exports and forged signatures',()=>{
 const dir=temporary(),s=openStore(dir);
 try{
  s.append('operator','TRANSACTION',{amount:12500});const old=s.bundle(),publicBefore=s.trust;
  const legacy={signer:publicBefore.signer,timestamp:publicBefore.timestamp,auditSigner:publicBefore.auditSigner};
  const legacyResult=verifyEvidence(old,legacy);assert.equal(legacyResult.integrityValid,true);assert.equal(legacyResult.valid,false);assert.equal(legacyResult.trustStatus,'unknown');assert(legacyResult.issues.some(i=>i.code==='TRUST_STATUS_UNAVAILABLE'));
  const lastEvent=JSON.stringify(s.events());s.revoke('admin');assert.equal(JSON.stringify(s.events()),lastEvent);
  assert.equal(verifyEvidence(s.bundle(),publicBefore).valid,false);
  const result=verifyEvidence(old,s.trust);assert.equal(result.integrityValid,true);assert.equal(result.trusted,false);assert.equal(result.valid,false);assert(result.issues.some(i=>i.code==='SIGNER_REVOKED'));
  const stale=verifyEvidence(old,publicBefore,undefined,Date.now()+STATUS_MAX_AGE_MS+1000);assert.equal(stale.valid,false);assert.equal(stale.integrityValid,true);assert(stale.issues.some(i=>i.code==='KEY_STATUS_STALE'));
  const secrets=JSON.parse(readFileSync(join(dir,'keys.json'),'utf8'));
  const forged=makeEvent({...old.events[0].body,data:{amount:99900}},secrets.signer.privateKey,secrets.timestamp.privateKey);
  const body={count:1,head:forged.hash,signerId:keyId(secrets.signer.publicKey)};
  const fake={events:[forged],checkpoint:{body,signature:signature(body,secrets.signer.privateKey)}};
  const forgedResult=verifyEvidence(fake,s.trust);assert.equal(forgedResult.integrityValid,true);assert.equal(forgedResult.valid,false);
  const wrongStatus=structuredClone(s.trust);wrongStatus.keyStatus.body.keys[0].status='active';assert(verifyEvidence(old,wrongStatus).issues.some(i=>i.code==='KEY_STATUS_INVALID'));
  // Offline checks cannot learn later revocation from an authentic pre-revocation status snapshot.
  assert.equal(verifyEvidence(old,publicBefore).valid,true);
 }finally{s.db.close();rmSync(dir,{recursive:true,force:true});}
});

test('one recovery certificate confirms an anchored prefix without rewriting receipts or blessing an uncertain tail',()=>{
 const dir=temporary();let s=openStore(dir);
 try{
  for(let i=0;i<20;i++)s.append('operator','TRANSACTION',{amount:100+i});
  const retained=s.bundle();s.append('operator','TRANSACTION',{amount:500});const later=s.bundle();
  const before=JSON.stringify(s.events()),id=s.trust.keyStatus.body.legacySignerId;s.revoke('admin');
  const wrong=structuredClone(retained.checkpoint);wrong.body.head='f'.repeat(64);
  const secret=JSON.parse(readFileSync(join(dir,'keys.json'),'utf8'));wrong.signature=signature(wrong.body,secret.signer.privateKey);
  assert.throws(()=>s.recover('admin',wrong),{code:'RECOVERY_CHECKPOINT_MISMATCH'});assert.equal(s.setting().revoked,1);assert.equal(s.db.prepare('SELECT COUNT(*) AS n FROM recoveries').get().n,0);
  const cert=s.recover('admin',retained.checkpoint);assert.equal(cert.body.count,20);assert.notEqual(cert.body.newSignerId,id);assert.equal(JSON.stringify(s.events()),before);assert.equal(s.db.prepare('SELECT COUNT(*) AS n FROM recoveries').get().n,1);
  const confirmed=verifyEvidence(retained,s.trust);assert.equal(confirmed.valid,true);assert.equal(confirmed.recoveredThrough,20);
  const uncertain=verifyEvidence(later,s.trust);assert.equal(uncertain.integrityValid,true);assert.equal(uncertain.valid,false);assert(uncertain.issues.some(i=>i.code==='SIGNER_REVOKED'));
  const forged=structuredClone(retained);forged.events[0].body.data.amount=999;assert.equal(verifyEvidence(forged,s.trust).valid,false);
  const next=s.append('operator','TRANSACTION',{amount:200});assert.equal(next.body.signerId,cert.body.newSignerId);assert.equal(s.health().integrityValid,true);
  s.db.close();s=openStore(dir);assert.equal(s.setting().revoked,0);assert.equal(s.trust.keyStatus.body.keys.find(k=>k.id===id).status,'revoked');assert.equal(verifyEvidence(retained,s.trust).valid,true);
  const tampered=structuredClone(s.trust);tampered.keyStatus.body.recoveries[0].body.count=21;assert.equal(verifyEvidence(later,tampered).valid,false);
 }finally{s.db.close();rmSync(dir,{recursive:true,force:true});}
});

test('full-prefix recovery resumes a trusted journal and works across repeated rotations',()=>{
 const dir=temporary(),s=openStore(dir);
 try{
  s.append('operator','TRANSACTION',{amount:100});
  for(let round=0;round<3;round++){
   const retained=s.bundle(),old=JSON.stringify(s.events());s.revoke('admin');s.recover('admin',retained.checkpoint);assert.equal(JSON.stringify(s.events()),old);
   assert.equal(verifyEvidence(retained,s.trust).valid,true);
   s.append('operator','TRANSACTION',{amount:200+round});assert.equal(s.health().valid,true);
  }
  assert.equal(s.trust.keyStatus.body.keys.length,4);
 }finally{s.db.close();rmSync(dir,{recursive:true,force:true});}
});

test('legacy databases with a revoked flag retain the revoked status after migration and recovery',()=>{
 const dir=temporary();let s=openStore(dir);
 try{
  s.append('operator','TRANSACTION',{amount:100});const old=s.bundle();
  s.db.prepare('UPDATE settings SET revoked=1 WHERE id=1').run();const id=s.trust.keyStatus.body.legacySignerId;s.db.close();s=openStore(dir);
  assert.equal(s.trust.keyStatus.body.keys.find(k=>k.id===id).status,'revoked');s.recover('admin',old.checkpoint);assert.equal(s.trust.keyStatus.body.keys.find(k=>k.id===id).status,'revoked');
 }finally{s.db.close();rmSync(dir,{recursive:true,force:true});}
});

test('admin recovery is role/CSRF/confirmation protected; current trust metadata drives UI and CLI decisions',async()=>{
 const dir=temporary(),s=openStore(dir);for(const role of ['admin','operator'])s.db.prepare('INSERT INTO users(username,password,role) VALUES(?,?,?)').run(role,passwordHash('recovery-test-password'),role);
 const server=createApp(s).listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));const origin=`http://127.0.0.1:${server.address().port}`;
 const req=(path,body,headers={})=>fetch(origin+'/api/'+path,{method:body===undefined?'GET':'POST',headers:{'Content-Type':'application/json',...headers},body:body===undefined?undefined:JSON.stringify(body)});
 const login=async role=>{const r=await req('login',{username:role,password:'recovery-test-password'});return {Cookie:r.headers.get('set-cookie').split(';')[0],'X-CSRF-Token':(await r.json()).csrf};};
 try{
  const enrollment=await enrollMfa(req,await login('admin')),admin=enrollment.headers,operator=(await enrollMfa(req,await login('operator'))).headers;const proof=()=>({password:'recovery-test-password',code:enrollment.codes.pop()});s.append('operator','TRANSACTION',{amount:12500});const old=s.bundle(),body={confirmation:'RECOVER',trustedCopyConfirmed:true,checkpoint:old.checkpoint};
  assert.equal((await req('recover',body)).status,401);assert.equal((await req('recover',body,operator)).status,403);assert.equal((await req('recover',body,{...admin,'X-CSRF-Token':'bad'})).status,403);
  assert.equal((await req('revoke',{confirmation:'REVOKE',...proof()},admin)).status,200);
  const revoked=await (await req('verify-evidence',old,operator)).json();assert.equal(revoked.integrityValid,true);assert.equal(revoked.valid,false);assert.equal(revoked.trustStatus,'untrusted');
  assert.equal((await req('recover',{...body,trustedCopyConfirmed:false,...proof()},admin)).status,400);
  const response=await req('recover',{...body,...proof()},admin);assert.equal(response.status,200);assert.equal((await response.json()).certificate.body.count,old.events.length);
  assert.equal((await (await req('verify-evidence',old,operator)).json()).valid,true);
  const trustResponse=await req('trust',undefined,operator);assert.equal(trustResponse.status,200);const trust=await trustResponse.json();
  writeFileSync(join(dir,'old-export.json'),JSON.stringify(old));writeFileSync(join(dir,'trusted.json'),JSON.stringify(trust));
  const cli=fileURLToPath(new URL('../src/verify.js',import.meta.url));const r=spawnSync(process.execPath,[cli,join(dir,'old-export.json'),join(dir,'trusted.json')],{encoding:'utf8'});assert.equal(r.status,0,r.stderr);
  assert.equal((await req('transactions',{amount:100,currency:'PKR',reference:'After recovery',requestId:'after-recovery-001'},operator)).status,201);
 }finally{await new Promise(r=>server.close(r));s.db.close();rmSync(dir,{recursive:true,force:true});}
});
