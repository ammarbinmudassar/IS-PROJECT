// Version 2 is a lossless transport encoding. Signed event bodies are never rewritten.
const object=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
const standardStamp=e=>({hash:e.hash,time:e.body?.time,authority:'LOCAL_SIMULATION'});
function compactEvent(e){
 if(!object(e))return e;
 const copy={...e},stamp=e.stamp,expected=standardStamp(e);
 // Keep unusual/altered attestations verbatim so export cannot repair tampered evidence.
 if(object(stamp)&&Object.keys(stamp).length===3&&Object.keys(expected).every(k=>stamp[k]===expected[k]))delete copy.stamp;
 return copy;
}
export function compactEvidence(bundle){
 const result={...bundle,format:'repudiation-resolver/2',events:bundle.events.map(compactEvent)};
 if(bundle.auditTrail){result.auditTrail={...bundle.auditTrail,events:bundle.auditTrail.events.map(compactEvent)};delete result.auditTrail.format;}
 return result;
}
export function expandEvidence(bundle){
 if(bundle?.format!=='repudiation-resolver/2')return bundle;
 if(!Array.isArray(bundle.events)||(bundle.auditTrail!==undefined&&(!object(bundle.auditTrail)||!Array.isArray(bundle.auditTrail.events)||Object.hasOwn(bundle.auditTrail,'format'))))return null;
 const expand=e=>object(e)&&!Object.hasOwn(e,'stamp')?{...e,stamp:standardStamp(e)}:e;
 return {...bundle,format:'repudiation-resolver/1',events:bundle.events.map(expand),...(bundle.auditTrail?{auditTrail:{...bundle.auditTrail,format:'repudiation-resolver/1',events:bundle.auditTrail.events.map(expand)}}:{})};
}
export function compactTrust(trust){
 return {format:'repudiation-resolver/keys/2',timestamp:trust.timestamp,auditSigner:trust.auditSigner,keyStatus:trust.keyStatus};
}
export function expandTrust(trust){
 if(trust?.format!=='repudiation-resolver/keys/2')return trust;
 const body=trust.keyStatus?.body;
 const signer=Array.isArray(body?.keys)?body.keys.find(k=>k?.id===body.currentSignerId)?.publicKey:undefined;
 return {...trust,signer};
}
