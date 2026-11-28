import {expandEvidence,expandTrust} from './formats.js';
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
export const canonical = value => JSON.stringify(value, (_, v) => v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.keys(v).sort().map(k => [k,v[k]])) : v);
export const hash = value => createHash('sha256').update(canonical(value)).digest('hex');
export function keys() { return generateKeyPairSync('ed25519', {publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}}); }
export const signature = (value, key) => sign(null, Buffer.from(canonical(value)), key).toString('base64');
export function valid(value, sig, key) { try { return verify(null, Buffer.from(canonical(value)), key, Buffer.from(sig,'base64')); } catch { return false; } }
export function makeEvent(body, key, timestampKey) {
  const digest = hash(body);
  const stamp = {hash:digest,time:body.time,authority:'LOCAL_SIMULATION'};
  return {body,hash:digest,signature:signature(digest,key),stamp,stampSignature:signature(stamp,timestampKey)};
}
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
export const keyId = publicKey => hash(publicKey);
const checkpointShape = cp => record(cp) && record(cp.body) && Number.isSafeInteger(cp.body.count) && cp.body.count >= 0 && typeof cp.body.head === 'string' && /^[a-f0-9]{64}$/.test(cp.body.head) && typeof cp.signature === 'string';
export const STATUS_MAX_AGE_MS=15*60*1000;
export function readKeyStatus(trust,now=Date.now()) {
  const signed=trust?.keyStatus,body=signed?.body;
  if(!record(body) || !valid(body,signed.signature,trust?.auditSigner) || !Array.isArray(body.keys) || !Array.isArray(body.recoveries) || typeof body.legacySignerId!=='string')return {available:false,code:signed?'KEY_STATUS_INVALID':'TRUST_STATUS_UNAVAILABLE'};
  if(!body.keys.length || body.keys.some(k=>!record(k)||typeof k.publicKey!=='string'||k.id!==keyId(k.publicKey)||!['active','revoked'].includes(k.status)) || new Set(body.keys.map(k=>k.id)).size!==body.keys.length || !body.keys.some(k=>k.id===body.legacySignerId))return {available:false,code:'KEY_STATUS_INVALID'};
  if(body.currentSignerId!==undefined&&!body.keys.some(k=>k.id===body.currentSignerId))return {available:false,code:'KEY_STATUS_INVALID'};
  if(body.sections!==undefined&&(!Array.isArray(body.sections)||new Set(body.sections.map(s=>s?.id)).size!==body.sections.length||body.sections.some(s=>!record(s)||!body.keys.some(k=>k.id===s.id)||!Number.isSafeInteger(s.startSequence)||s.startSequence<1||typeof s.previous!=='string'||!/^[a-f0-9]{64}$/.test(s.previous)||(s.endSequence!==null&&(!Number.isSafeInteger(s.endSequence)||s.endSequence<s.startSequence-1||typeof s.head!=='string'||!/^[a-f0-9]{64}$/.test(s.head))))))return {available:false,code:'KEY_STATUS_INVALID'};
  if(body.reviews!==undefined&&!Array.isArray(body.reviews))return {available:false,code:'KEY_STATUS_INVALID'};
  const issued=Date.parse(body.issuedAt);
  if(!Number.isFinite(issued)||issued>now+60000||now-issued>STATUS_MAX_AGE_MS)return {...body,available:false,code:'KEY_STATUS_STALE'};
  return {available:true,...body};
}
function signingPublic(body,trust,status,checkpoint=false) {
  if(checkpoint&&body?.keyRole==='audit')return trust.auditSigner;
  const id=body?.signerId||status.legacySignerId;
  return status.keys?.find(k=>k.id===id)?.publicKey || (!body?.signerId || body.signerId===keyId(trust.signer) ? trust.signer : undefined);
}
// Integrity checks do not establish that the signing key is still trusted.
export function verifyEventChain(events,trust,status=readKeyStatus(trust),now=Date.now(),start={}) {
  const startSequence=start.startSequence??1;
  const issues=[],signerIds=new Set();let previous=start.previous??'0'.repeat(64),time=0,checked=0;
  for(const e of events) {
    const i=checked++;if(e?.body)signerIds.add(e.body.signerId||status.legacySignerId);
    const fail=code=>issues.push({code,sequence:startSequence+i});
    if(!record(e)||!record(e.body)||!record(e.stamp)||typeof e.hash!=='string'||!/^[a-f0-9]{64}$/.test(e.hash)||typeof e.body.time!=='string'){fail('MALFORMED_EVENT');continue;}
    const b=e.body;
    if(b.sequence!==startSequence+i||b.previous!==previous)fail('CHAIN_BROKEN');
    if(hash(b)!==e.hash)fail('CONTENT_ALTERED');
    if(!valid(e.hash,e.signature,signingPublic(b,trust,status)))fail('BAD_SIGNATURE');
    if(!valid(e.stamp,e.stampSignature,trust.timestamp)||e.stamp.hash!==e.hash||e.stamp.time!==b.time||e.stamp.authority!=='LOCAL_SIMULATION')fail('BAD_TIMESTAMP');
    const t=Date.parse(b.time);if(!Number.isFinite(t)||t<time||t>now+60000)fail('CLOCK_ANOMALY');
    time=t;previous=e.hash;
  }
  return {issues,head:previous,checked,signerIds:[...signerIds]};
}
export function verifyEvidence(bundle,trust,retainedCheckpoint,now=Date.now()) {
  bundle=expandEvidence(bundle);trust=expandTrust(trust);
  const invalid=()=>({valid:false,integrityValid:false,trusted:false,trustStatus:'unknown',issues:[{code:'INVALID_EVIDENCE'}]});
  if(!record(bundle)||!Array.isArray(bundle.events)||!record(trust)||typeof trust.signer!=='string'||typeof trust.timestamp!=='string'||!checkpointShape(bundle.checkpoint)||(retainedCheckpoint!==undefined&&!checkpointShape(retainedCheckpoint)))return invalid();
  const status=readKeyStatus(trust,now),cp=bundle.checkpoint,isSection=cp.body.scope==='section';
  const section=isSection?status.sections?.find(s=>s.id===cp.body.sectionId):null;
  const startSequence=isSection?cp.body.startSequence:1,previous=isSection?cp.body.previous:'0'.repeat(64);
  if(!Number.isSafeInteger(startSequence)||startSequence<1||typeof previous!=='string'||!/^[a-f0-9]{64}$/.test(previous))return invalid();
  const chain=verifyEventChain(bundle.events,trust,status,now,{startSequence,previous}),issues=chain.issues;
  const eventAt=sequence=>bundle.events[sequence-startSequence];
  const fail=code=>{if(!issues.some(i=>i.code===code))issues.push({code});};
  if(isSection&&status.available&&(!section||section.startSequence!==startSequence||section.previous!==previous||cp.body.signerId!==section.id||(section.endSequence!==null&&section.endSequence!==undefined&&startSequence+bundle.events.length-1>section.endSequence)||bundle.events.some(e=>(e?.body?.signerId||status.legacySignerId)!==section.id)))fail('SECTION_MISMATCH');
  if(!valid(cp.body,cp.signature,signingPublic(cp.body,trust,status,true)))fail('BAD_CHECKPOINT');
  if(cp.body.count!==bundle.events.length||cp.body.head!==chain.head)fail('CHECKPOINT_MISMATCH');
  if(retainedCheckpoint!==undefined){
    const a=retainedCheckpoint;
    if(!valid(a.body,a.signature,signingPublic(a.body,trust,status,true)))fail('BAD_CHECKPOINT');
    if((a.body.scope||'all')!==(cp.body.scope||'all')||(isSection&&(a.body.sectionId!==cp.body.sectionId||a.body.startSequence!==startSequence||a.body.previous!==previous)))fail('CHECKPOINT_SCOPE_MISMATCH');
    if(a.body.count>bundle.events.length||a.body.head!==(a.body.count===0?(isSection?previous:'0'.repeat(64)):bundle.events[a.body.count-1]?.hash))fail('CHECKPOINT_MISMATCH');
    if(a.body.auditHead!==undefined){const list=bundle.auditTrail?.events;
      if(!Array.isArray(list)||!Number.isSafeInteger(a.body.auditCount)||a.body.auditCount<0||a.body.auditCount>list.length||a.body.auditHead!==(a.body.auditCount===0?'0'.repeat(64):list[a.body.auditCount-1]?.hash))fail('AUDIT_CHECKPOINT_MISMATCH');}
  }
  if(cp.body.auditHead!==undefined&&(!record(bundle.auditTrail)||bundle.auditTrail.checkpoint?.body?.head!==cp.body.auditHead||bundle.auditTrail.checkpoint?.body?.count!==cp.body.auditCount))fail('AUDIT_CHECKPOINT_MISMATCH');
  if(bundle.auditTrail!==undefined){
    const a=bundle.auditTrail;
    if(!record(a)||!Array.isArray(a.events)||!checkpointShape(a.checkpoint)||a.auditTrail!==undefined)fail('AUDIT_INVALID_EVIDENCE');
    else {
      // The operational audit uses its own independently pinned key, not a transaction epoch.
      const auditTrust={signer:trust.auditSigner,timestamp:trust.timestamp};
      const r=verifyEventChain(a.events,auditTrust,{},now);
      for(const i of r.issues)issues.push({...i,code:'AUDIT_'+i.code});
      if(!valid(a.checkpoint.body,a.checkpoint.signature,trust.auditSigner))fail('AUDIT_BAD_CHECKPOINT');
      if(a.checkpoint.body.count!==a.events.length||a.checkpoint.body.head!==r.head)fail('AUDIT_CHECKPOINT_MISMATCH');
    }
  }
  const integrityValid=issues.length===0;
  let trusted=status.available,recoveredThrough=0;const reviewedSections=[];let reviewUsed=false;
  if(!status.available)fail(status.code);
  else {
    const revokedIds=new Set(status.keys.filter(k=>k.status==='revoked').map(k=>k.id));
    // A valid revocation in the evidence is also authoritative, even with an older status snapshot.
    for(const e of [...bundle.events,...(Array.isArray(bundle.auditTrail?.events)?bundle.auditTrail.events:[])])if(e?.body?.action==='SIGNER_REVOKED')revokedIds.add(e.body.data?.signerId||status.legacySignerId);
    const approved=[];
    for(const cert of status.reviews||[]){
      const b=cert?.body,manifest=status.sections?.find(s=>s.id===b?.sectionId);
      if(!record(b)||b.basis!=='ADMIN_INVESTIGATION'||!manifest||b.startSequence!==manifest.startSequence||b.endSequence!==manifest.endSequence||b.head!==manifest.head||b.previous!==manifest.previous||!Number.isSafeInteger(b.endSequence)||b.endSequence<b.startSequence||typeof b.reason!=='string'||!b.reason.trim()||typeof b.reference!=='string'||!b.reference.trim()||!Number.isFinite(Date.parse(b.time))||Date.parse(b.time)>now+60000||!valid(b,cert.signature,trust.auditSigner))continue;
      if(eventAt(b.startSequence)?.body.previous===b.previous&&eventAt(b.endSequence)?.hash===b.head){approved.push(b);}
    }
    const reviewed=(id,sequence)=>{const review=approved.find(b=>b.sectionId===id&&sequence>=b.startSequence&&sequence<=b.endSequence);if(review){reviewUsed=true;if(!reviewedSections.some(r=>r.sectionId===id))reviewedSections.push(review);}return Boolean(review);};
    const certificates=[];
    for(const cert of status.recoveries){
      const body=cert?.body,newKey=status.keys.find(k=>k.id===body?.newSignerId);
      if(!record(body)||!checkpointShape({body:{count:body.count,head:body.head},signature:cert?.signature})||!newKey||newKey.status!=='active'||revokedIds.has(newKey.id)||!valid(body,cert.signature,newKey.publicKey))continue;
      if(body.count<=startSequence+bundle.events.length-1&&body.head===(body.count===0?'0'.repeat(64):eventAt(body.count)?.hash))certificates.push(body);
    }
    const recovered=(id,seq)=>certificates.some(c=>(c.oldSignerId===id||c.signerIds?.includes(id))&&seq<=c.count);
    for(const e of bundle.events){
      const id=e?.body?.signerId||status.legacySignerId,k=status.keys.find(k=>k.id===id);
      if(!k){trusted=false;fail('UNKNOWN_SIGNER');}
      else if(revokedIds.has(k.id)){
        if(recovered(id,e?.body?.sequence))recoveredThrough=Math.max(recoveredThrough,e.body.sequence);
        else if(!reviewed(id,e?.body?.sequence)){trusted=false;fail('SIGNER_REVOKED');}
      }
    }
    if(cp.body.keyRole!=='audit'){
      const id=cp.body.signerId||status.legacySignerId,k=status.keys.find(k=>k.id===id);
      if(!k){trusted=false;fail('UNKNOWN_SIGNER');}
      else if(revokedIds.has(k.id)&&!recovered(id,startSequence+cp.body.count-1)&&!reviewed(id,startSequence+cp.body.count-1)){trusted=false;fail('SIGNER_REVOKED');}
    }
  }
  return {valid:integrityValid&&trusted,integrityValid,trusted:integrityValid&&trusted,trustStatus:!status.available?'unknown':trusted&&integrityValid?'trusted':'untrusted',statusAsOf:status.available?status.issuedAt:null,recoveredThrough,scope:isSection?'section':'all',sectionId:isSection?cp.body.sectionId:null,trustBasis:reviewUsed?'admin_review':recoveredThrough?'retained_checkpoint':'signatures',reviewedSections,issues,checked:bundle.events.length};
}
// Bound untrusted file complexity before canonicalization and cryptographic work.
export function verifyEvidenceUpload(bundle,trust) {
  const invalid=()=>({valid:false,issues:[{code:'INVALID_EVIDENCE'}]});
  if(!record(bundle) || !['repudiation-resolver/1','repudiation-resolver/2'].includes(bundle.format) || !Array.isArray(bundle.events) || bundle.events.length>2000 || (bundle.auditTrail!==undefined && (!record(bundle.auditTrail) || (bundle.format==='repudiation-resolver/1'?bundle.auditTrail.format!=='repudiation-resolver/1':Object.hasOwn(bundle.auditTrail,'format')) || !Array.isArray(bundle.auditTrail.events) || bundle.auditTrail.events.length>2000))) return invalid();
  const pending=[[bundle,0]];let nodes=0;
  while(pending.length) {
    const [value,depth]=pending.pop();
    if(++nodes>100000 || depth>32)return invalid();
    if(value && typeof value==='object')for(const child of Object.values(value))pending.push([child,depth+1]);
  }
  return verifyEvidence(bundle,trust);
}
export function transaction(input) {
  if (!input || typeof input!=='object' || Array.isArray(input) || Object.keys(input).some(k=>!['amount','currency','reference','requestId'].includes(k)) || !Number.isSafeInteger(input.amount) || input.amount<1 || input.amount>100000000000 || typeof input.currency!=='string' || !/^[A-Z]{3}$/.test(input.currency) || typeof input.reference!=='string' || input.reference.trim().length<1 || input.reference.length>100 || typeof input.requestId!=='string' || !/^[a-zA-Z0-9_-]{8,80}$/.test(input.requestId)) throw Object.assign(new Error('Invalid transaction fields'),{status:400,code:'INVALID_TRANSACTION'});
  return {...input,reference:input.reference.trim()};
}
