import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {openStore} from '../src/store.js';
import {canonical,signature,verifyEvidence,verifyEvidenceUpload} from '../src/security.js';
import {compactEvidence,expandEvidence,compactTrust} from '../src/formats.js';
function fixture(run){const dir=mkdtempSync(join(tmpdir(),'compact-evidence-')),s=openStore(dir);try{for(let i=0;i<6;i++)s.append('analyst','TRANSACTION',{amount:100+i,currency:'PKR',reference:'Invoice '+i,decision:'ALLOWED',rule:'MAX_AMOUNT',ruleVersion:1});s.appendAudit('administrator','MFA_ENABLED',{});return run(s,dir);}finally{s.db.close();rmSync(dir,{recursive:true,force:true});}}
test('compact exports remove only reconstructible fields and preserve every signed body, hash and signature',()=>fixture(s=>{
 const original=s.bundle(),before=JSON.stringify(s.events()),compact=compactEvidence(original),expanded=expandEvidence(compact),trust=s.exportTrust();
 assert.equal(compact.format,'repudiation-resolver/2');assert(!Object.hasOwn(compact.auditTrail,'format'));assert(compact.events.every(e=>!Object.hasOwn(e,'stamp')));
 assert.deepEqual(expanded,original);assert.equal(canonical(expanded.events.map(e=>e.body)),canonical(original.events.map(e=>e.body)));assert.equal(JSON.stringify(s.events()),before);
 assert.equal(verifyEvidenceUpload(compact,trust).valid,true);assert.equal(verifyEvidence(compact,s.trust,original.checkpoint).valid,true);
 const rawSize=Buffer.byteLength(JSON.stringify(original,null,2)),compactSize=Buffer.byteLength(JSON.stringify(compact,null,2));assert(compactSize<rawSize*.9);
 const active=s.trust.signer,keyText=JSON.stringify(active).slice(1,-1);assert.equal(JSON.stringify(trust).split(keyText).length-1,1);assert(!Object.hasOwn(trust,'signer'));assert.equal(trust.keyStatus.body.currentSignerId,s.trust.keyStatus.body.currentSignerId);assert(trust.keyStatus.body.keys.every(k=>!Object.hasOwn(k,'revokedAt')));
}));
test('compact verification still detects altered amounts, chain removal/reordering, missing timestamp signatures and malformed formats',()=>fixture(s=>{
 const bundle=compactEvidence(s.bundle()),trust=compactTrust(s.trust);
 const altered=structuredClone(bundle);altered.events[2].body.data.amount=900;assert(verifyEvidenceUpload(altered,trust).issues.some(i=>i.code==='CONTENT_ALTERED'&&i.sequence===3));
 const removed=structuredClone(bundle);removed.events.splice(2,1);assert(verifyEvidenceUpload(removed,trust).issues.some(i=>i.code==='CHAIN_BROKEN'));
 const reordered=structuredClone(bundle);[reordered.events[0],reordered.events[1]]=[reordered.events[1],reordered.events[0]];assert.equal(verifyEvidenceUpload(reordered,trust).valid,false);
 const missing=structuredClone(bundle);delete missing.events[0].stampSignature;assert(verifyEvidenceUpload(missing,trust).issues.some(i=>i.code==='BAD_TIMESTAMP'));
 const downgraded={...bundle,format:'repudiation-resolver/1'};assert.equal(verifyEvidenceUpload(downgraded,trust).valid,false);
 for(const value of [{...bundle,events:null},{...bundle,auditTrail:{...bundle.auditTrail,format:'repudiation-resolver/1'}},{...bundle,events:[null]},{...bundle,events:[{body:null}]}])assert.equal(verifyEvidenceUpload(value,trust).valid,false);
}));
test('compaction never repairs an altered timestamp and retains old-file verification and revocation policy',()=>fixture((s,dir)=>{
 const raw=s.bundle(),damaged=structuredClone(raw);damaged.events[0].stamp.time='2000-01-01T00:00:00.000Z';const damagedCompact=compactEvidence(damaged);assert.deepEqual(damagedCompact.events[0].stamp,damaged.events[0].stamp);assert(verifyEvidence(damagedCompact,s.trust).issues.some(i=>i.code==='BAD_TIMESTAMP'));
 const legacy=structuredClone(s.trust);delete legacy.keyStatus.body.currentSignerId;const audit=JSON.parse(readFileSync(join(dir,'audit-keys.json'),'utf8'));legacy.keyStatus.signature=signature(legacy.keyStatus.body,audit.privateKey);
 assert.equal(verifyEvidence(raw,legacy).valid,true);assert.equal(verifyEvidence(compactEvidence(raw),legacy).valid,true);
 s.revoke('administrator');const result=verifyEvidence(compactEvidence(raw),s.exportTrust());assert.equal(result.integrityValid,true);assert.equal(result.trusted,false);assert(result.issues.some(i=>i.code==='SIGNER_REVOKED'));
}));
test('offline CLI accepts compact files with retained checkpoints and rejects edited key status',()=>fixture((s,dir)=>{
 const bundle=s.bundle(),evidence=join(dir,'evidence.json'),keys=join(dir,'trusted.json'),checkpoint=join(dir,'checkpoint.json'),trust=s.exportTrust();writeFileSync(evidence,JSON.stringify(compactEvidence(bundle)));writeFileSync(keys,JSON.stringify(trust));writeFileSync(checkpoint,JSON.stringify(bundle.checkpoint));
 const cli=fileURLToPath(new URL('../src/verify.js',import.meta.url)),r=spawnSync(process.execPath,[cli,evidence,keys,checkpoint],{encoding:'utf8'});assert.equal(r.status,0,r.stderr);assert.equal(JSON.parse(r.stdout).valid,true);
 const altered=structuredClone(trust);altered.keyStatus.body.keys[0].status='revoked';assert.equal(verifyEvidence(compactEvidence(bundle),altered).valid,false);
}));
