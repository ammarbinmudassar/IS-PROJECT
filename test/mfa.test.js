import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,unlinkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {openStore,passwordHash} from '../src/store.js';
import {createApp} from '../src/server.js';
import {openMfa,authenticator} from '../src/mfa.js';
import {enrollMfa} from './mfa-helper.mjs';
import {verifyEvidence} from '../src/security.js';
async function fixture(run){
 const dir=mkdtempSync(join(tmpdir(),'journal-mfa-')),s=openStore(dir);s.db.prepare('INSERT INTO users(username,password,role) VALUES(?,?,?)').run('administrator',passwordHash('admin-test-password'),'admin');s.db.prepare('INSERT INTO users(username,password,role) VALUES(?,?,?)').run('analyst',passwordHash('operator-test-password'),'operator');
 const server=createApp(s).listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
 const request=(path,body,headers={})=>fetch(`http://127.0.0.1:${server.address().port}/api/`+path,{method:body===undefined?'GET':'POST',headers:{'Content-Type':'application/json',...headers},body:body===undefined?undefined:JSON.stringify(body)});
 const login=async(account='administrator')=>{const r=await request('login',{username:account,password:account==='analyst'?'operator-test-password':'admin-test-password'});const body=await r.json();return {body,headers:{Cookie:r.headers.get('set-cookie').split(';')[0],'X-CSRF-Token':body.csrf}};};
 try{await run({s,dir,request,login});}finally{await new Promise(r=>server.close(r));s.db.close();rmSync(dir,{recursive:true,force:true});}
}
test('admin enrollment is mandatory, CSRF protected, locally generated, encrypted, and hidden from evidence',()=>fixture(async({s,dir,request,login})=>{
 const first=await login();assert.equal(first.body.mfaSetupRequired,true);
 for(const path of ['status','events','export'])assert.equal((await request(path,undefined,first.headers)).status,403);
 assert.equal((await request('mfa/setup',{}, {...first.headers,'X-CSRF-Token':'wrong'})).status,403);
 const setup=await (await request('mfa/setup',{},first.headers)).json();assert.match(setup.qr,/^data:image\/png;base64,/);assert.match(setup.secret,/^[A-Z2-7]+$/);
 assert.equal((await request('mfa/confirm',{code:'invalid'},first.headers)).status,401);assert.equal(s.db.prepare('SELECT COUNT(*) AS n FROM mfa').get().n,0);
 const enrolled=await enrollMfa(request,first.headers);assert.equal(enrolled.codes.length,8);assert.equal((await request('events',undefined,enrolled.headers)).status,200);assert.equal((await request('events',undefined,first.headers)).status,401);
 const row=s.db.prepare('SELECT * FROM mfa').get();assert(!row.secret.includes(setup.secret));assert(!row.recovery.includes(enrolled.codes[0]));assert.equal(readFileSync(join(dir,'mfa-encryption.key')).length,32);
 const exported=JSON.stringify(s.bundle());assert(!exported.includes(setup.secret));assert(!exported.includes(enrolled.codes[0]));
}));
test('second-factor login gates sessions, rejects reused codes and consumes recovery codes once',()=>fixture(async({request,login})=>{
 const initial=await login(),enrolled=await enrollMfa(request,initial.headers),code=enrolled.codes.pop();
 const pending=await login();assert.equal(pending.body.mfaRequired,true);assert.equal((await request('events',undefined,pending.headers)).status,403);
 assert.equal((await request('mfa/verify',{code:authenticator(enrolled.secret).generate()},pending.headers)).status,401);
 const r=await request('mfa/verify',{code},pending.headers);assert.equal(r.status,200);const body=await r.json(),full={Cookie:r.headers.get('set-cookie').split(';')[0],'X-CSRF-Token':body.csrf};assert.equal((await request('events',undefined,full)).status,200);assert.equal((await request('events',undefined,pending.headers)).status,401);
 const next=await login();assert.equal((await request('mfa/verify',{code},next.headers)).status,401);
}));
test('key replacement needs fresh MFA and password, preserves revoked history, and resumes new signatures',()=>fixture(async({s,request,login})=>{
 const enrolled=await enrollMfa(request,(await login()).headers),headers=enrolled.headers,proof=()=>({password:'admin-test-password',code:enrolled.codes.pop()});
 s.append('analyst','TRANSACTION',{amount:100});const original=s.bundle(),oldId=s.trust.keyStatus.body.legacySignerId;
 assert.equal((await request('revoke',{confirmation:'REVOKE'},headers)).status,401);
 const used=proof();assert.equal((await request('revoke',{confirmation:'REVOKE',...used},headers)).status,200);const before=JSON.stringify(s.events());
 assert.equal((await request('replace-signer',{confirmation:'REPLACE',...used},headers)).status,401);
 assert.equal((await request('replace-signer',{confirmation:'REPLACE',password:'wrong',code:enrolled.codes[0]},headers)).status,401);
 const response=await request('replace-signer',{confirmation:'REPLACE',...proof()},headers);assert.equal(response.status,200);assert.equal((await response.json()).historyConfirmed,false);
 assert.equal(s.setting().revoked,0);assert.equal(JSON.stringify(s.events()),before);assert.equal(s.trust.keyStatus.body.keys.find(k=>k.id===oldId).status,'revoked');assert.equal(s.trust.keyStatus.body.recoveries.length,0);assert.equal(verifyEvidence(original,s.trust).trustStatus,'untrusted');
 const added=s.append('analyst','TRANSACTION',{amount:200});assert.notEqual(added.body.signerId,oldId);assert.equal(s.health().integrityValid,true);assert.equal(s.health().trusted,false);
}));
test('authenticator replacement requires both factors and invalidates existing sessions',()=>fixture(async({request,login})=>{
 const enrolled=await enrollMfa(request,(await login()).headers);const pending=await login();
 assert.equal((await request('mfa/reset',{password:'admin-test-password'},pending.headers)).status,401);
 const response=await request('mfa/reset',{password:'admin-test-password',code:enrolled.codes.pop()},enrolled.headers);assert.equal(response.status,200);const body=await response.json(),headers={Cookie:response.headers.get('set-cookie').split(';')[0],'X-CSRF-Token':body.csrf};assert.equal(body.mfaSetupRequired,true);
 assert.equal((await request('events',undefined,enrolled.headers)).status,401);assert.equal((await request('events',undefined,headers)).status,403);
 const replacement=await enrollMfa(request,headers);assert.notEqual(replacement.secret,enrolled.secret);assert.equal((await request('events',undefined,replacement.headers)).status,200);
}));
test('MFA replay state and lockouts persist; missing encryption keys fail closed',()=>fixture(async({s,dir,request,login})=>{
 const enrolled=await enrollMfa(request,(await login()).headers),id=s.db.prepare("SELECT id FROM users WHERE username='administrator'").get().id,mfa=openMfa(s);
 for(let i=0;i<5;i++)assert.throws(()=>mfa.verify(id,'invalid'),{code:'INVALID_MFA_CODE'});
 assert.throws(()=>openMfa(s).verify(id,enrolled.codes[0]),{code:'MFA_LOCKED'});
 s.db.prepare('UPDATE mfa SET blocked_until=1').run();openMfa(s).verify(id,enrolled.codes[0]);assert.throws(()=>openMfa(s).verify(id,enrolled.codes[0]),{code:'INVALID_MFA_CODE'});
 unlinkSync(join(dir,'mfa-encryption.key'));assert.throws(()=>openMfa(s),/encryption key missing/);
}));

test('analyst requires MFA for reads and submissions, can replace own authenticator, and never gains admin permissions',()=>fixture(async({s,request,login})=>{
 const pending=await login('analyst');assert.equal(pending.body.mfaSetupRequired,true);
 for(const path of ['status','events','settings','export','trust','incidents'])assert.equal((await request(path,undefined,pending.headers)).status,403,path);
 assert.equal((await request('transactions',{amount:100,currency:'PKR',reference:'Blocked before MFA',requestId:'pending-operator-01'},pending.headers)).status,403);
 const enrolled=await enrollMfa(request,pending.headers);assert.equal((await request('events',undefined,enrolled.headers)).status,200);
 assert.equal((await request('transactions',{amount:100,currency:'PKR',reference:'After MFA',requestId:'verified-operator-01'},enrolled.headers)).status,201);
 for(const path of ['settings','revoke','replace-signer','recover'])assert.equal((await request(path,{},enrolled.headers)).status,403,path);
 const next=await login('analyst');assert.equal(next.body.mfaRequired,true);assert.equal((await request('export',undefined,next.headers)).status,403);
 assert.equal((await request('mfa/verify',{code:authenticator(enrolled.secret).generate()},next.headers)).status,401);
 const response=await request('mfa/verify',{code:enrolled.codes.pop()},next.headers);assert.equal(response.status,200);const session=await response.json(),headers={Cookie:response.headers.get('set-cookie').split(';')[0],'X-CSRF-Token':session.csrf};
 const reset=await request('mfa/reset',{password:'operator-test-password',code:enrolled.codes.pop()},headers);assert.equal(reset.status,200);const resetSession=await reset.json(),resetHeaders={Cookie:reset.headers.get('set-cookie').split(';')[0],'X-CSRF-Token':resetSession.csrf};assert.equal(resetSession.role,'operator');assert.equal(resetSession.mfaSetupRequired,true);
 assert.equal((await request('events',undefined,headers)).status,401);const replaced=await enrollMfa(request,resetHeaders);assert.notEqual(replaced.secret,enrolled.secret);assert.equal((await request('events',undefined,replaced.headers)).status,200);assert.equal((await request('settings',{amountLimit:1},replaced.headers)).status,403);
}));
