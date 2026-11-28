const $=id=>document.getElementById(id);
let csrf='',eventPage=1,eventTotalPages=1,eventRequest=0,serverCapabilities={},mfaSession=null,afterMfa=null,securityResolve=null,securityAction=null,incidentPage=1,incidentPages=1,incidentRequest=0;
const requestMessages={
  INVALID_MFA_CODE:'Code invalid or already used. Use the currently registered authenticator and wait for its next code, or use a saved recovery code.',
  MFA_LOCKED:'Too many incorrect codes. Wait five minutes.',
  MFA_REQUIRED:'Enter your authenticator code to continue.',
  MFA_SETUP_REQUIRED:'Set up your authenticator to continue.',
  MFA_CHALLENGE_EXPIRED:'Setup expired. Sign out and sign in again.',
  SECTION_NOT_REVOKED:'Only revoked sections can be reviewed.',
  SECTION_ALREADY_REVIEWED:'This section already has a recorded review.',
  SECTION_INTEGRITY_FAILED:'This section does not match its frozen evidence. Investigate the changes before approval.',
  EMPTY_SECTION:'This section has no records to review.',
  INVALID_REVIEW:'Enter an investigation summary and case reference.',
  INVALID_LOGIN:'Username or password incorrect.',
  ACCESS_DENIED:'Sign in with an authorized account, then try again.',
  PAYLOAD_TOO_LARGE:'Request size limit exceeded.',
  INVALID_FILTER:'Check the filters: dates must be valid and the from date cannot follow the to date.',
  RATE_LIMIT:'Too many requests. Wait one minute, then try again.',
  INVALID_RECOVERY_CHECKPOINT:'This checkpoint is invalid or belongs to another signer.',
  RECOVERY_CHECKPOINT_MISMATCH:'The retained checkpoint does not match the stored history. Recovery was stopped.',
  RECOVERY_INTEGRITY_FAILED:'The retained history failed integrity checks. Preserve it and restore a trusted backup.',
  REVOKE_FIRST:'Revoke the compromised key before starting recovery.',
  RECOVERY_CONFIRMATION_REQUIRED:'Confirm that the checkpoint was retained independently before compromise.'
};
function inspect(result){
  const body=result.body,data=body?.data||{};
  $('details').textContent=JSON.stringify(body?{fingerprint:result.hash,previousFingerprint:body.previous,signerId:body.signerId,signature:result.signature,timestampSignature:result.stampSignature,...(result.stamp&&(result.stamp.hash!==result.hash||result.stamp.time!==body.time||result.stamp.authority!=='LOCAL_SIMULATION')?{timestampAttestation:result.stamp}:{})}:result,null,2);
  $('dialog-title').textContent=body?`${result.journal==='operational'?'Operational audit':'Transaction journal'} event ${body.sequence}`:'Journal verification';
  let message='';
  if(typeof result.valid==='boolean')message=result.valid
    ? 'Integrity passed. Signing key trusted.'
    : result.issues.some(i=>i.code==='SIGNER_REVOKED')
      ? 'Signer revoked. Unconfirmed history is not trusted.'
      : 'Verification failed. Review the issues below.';
  else if(data.decision==='DENIED')message='Amount exceeds the transaction limit.';
  else if(data.decision==='ALLOWED')message='';
  else if(data.code)message=requestMessages[data.code]||'Request failed.';
  $('recommendation').textContent=message;$('recommendation').hidden=!message;
  $('event-summary').replaceChildren();
  const summary=body?{Action:body.action,Actor:body.actor,'Time (UTC)':body.time,Result:data.decision||'Recorded',...(data.amount!==undefined?{Amount:`${data.currency} ${(data.amount/100).toFixed(2)}`}:{}),...(data.reference?{Reference:data.reference}:{}),}:{'Events checked':result.checked??0,Integrity:result.integrityValid?'Passed':'Failed',Trust:result.trustStatus||'Unknown',Scope:result.scope==='section'?'Selected section':'Full history',...(result.trustBasis==='admin_review'?{'Trust basis':'Admin investigation'}:{}),Issues:result.issues.map(i=>i.code+(i.sequence===undefined?'':` at event ${i.sequence}`)).join(', ')||'None'};
  for(const [label,value] of Object.entries(summary)){const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=label;dd.textContent=value;$('event-summary').append(dt,dd);}
  $('event-extra').replaceChildren();
  const extra=body?Object.fromEntries(Object.entries(data).filter(([key])=>!['amount','currency','reference','decision'].includes(key))):{};
  const labels={id:'Transaction ID',requestId:'Request ID',reason:'Reason',code:'Error code',route:'Request route',rule:'Rule',ruleVersion:'Policy version',amountLimit:'Recorded limit',previous:'Previous limit',version:'Policy version'};
  for(const [key,value] of Object.entries(extra)){
    const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=labels[key]||key;
    dd.textContent=key==='amountLimit'&&data.currency?`${data.currency} ${(value/100).toFixed(2)}`:typeof value==='object'?JSON.stringify(value):String(value);
    $('event-extra').append(dt,dd);
  }
  const explanations={TRANSACTION:'The amount was checked against the limit in effect when this transaction was submitted.',LOGIN:'This account signed in.',LOGIN_FAILED:'A sign-in attempt failed.',ACCESS_DENIED:'An unauthorized request was blocked.',FAILURE:'A request failed. The error code identifies the cause.',SETTINGS_CHANGED:'An administrator changed the transaction policy.',SIGNER_REVOKED:'The signing key was revoked. Unconfirmed records from that key are no longer trusted.',SECTION_REVIEWED:'An administrator approved this frozen section after investigation. The signing key remains revoked.',SIGNER_REPLACED:'A replacement key was created for new transactions. Old revoked-key records remain untrusted.',MFA_ENABLED:'Authenticator MFA was enabled for this account.',MFA_LOGIN:'This account completed authenticator verification.',KEY_RECOVERED:'A new signing key was created. A saved checkpoint confirms only the covered history.',EXPORT:'An evidence file was exported.',VERIFICATION:'The stored journal was checked.',EVIDENCE_VERIFICATION:'An uploaded evidence file was checked.'};
  $('event-explanation').textContent=body?(explanations[body.action]||'This event records the action taken by the named account.'):'Integrity checks detect changes. Trust also depends on current key status and any authenticated recovery checkpoint.';
  $('evidence-dialog').querySelector('details').open=false;
  if(!$('evidence-dialog').open)$('evidence-dialog').showModal();
}
$('dialog-close').onclick=()=>$('evidence-dialog').close();
$('evidence-dialog').onclick=event=>{if(event.target!==$('evidence-dialog'))return;const rect=event.target.getBoundingClientRect();if(event.clientX<rect.left||event.clientX>rect.right||event.clientY<rect.top||event.clientY>rect.bottom)event.target.close();};
async function api(path,body){
  const res=await fetch('/api/'+path,{method:body===undefined?'GET':'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:body===undefined?undefined:JSON.stringify(body)});
  const data=await res.json();if(!res.ok)throw Object.assign(Error(requestMessages[data.error]||data.error),{code:data.error});return data;
}
function action(fn){return async e=>{e?.preventDefault();try{await fn(e);}catch(err){$('message').textContent=err.message;}};}
function updateOptions(id,values,label){const select=$(id),selected=select.value;select.replaceChildren();const any=document.createElement('option');any.value='';any.textContent=label;select.append(any);for(const value of values){const option=document.createElement('option');option.value=value;option.textContent=value;select.append(option);}select.value=selected;}
async function loadEvents(){
  const version=++eventRequest;
  const params=new URLSearchParams(new FormData($('event-filters')));params.set('page',eventPage);params.set('pageSize',$('page-size').value);
  $('event-list').setAttribute('aria-busy','true');$('previous-page').disabled=true;$('next-page').disabled=true;
  try{
    const data=await api('events?'+params);
    if(version!==eventRequest)return;
    if(!Array.isArray(data.items))throw Error('The backend is running older code. Stop it with Ctrl+C, run npm start again, then refresh this page.');
    eventPage=data.page;eventTotalPages=data.totalPages;
    updateOptions('event-action',data.actions,'Any action');updateOptions('event-actor',data.actors,'Any actor');
    $('events').replaceChildren();
    for(const event of data.items){
      const tr=document.createElement('tr');
      for(const value of [event.journal==='operational'?'Audit '+event.body.sequence:event.body.sequence,event.body.time,event.body.actor,event.body.action,event.body.data.decision||'Recorded']){const td=document.createElement('td');td.textContent=value;tr.append(td);}
      const td=document.createElement('td'),button=document.createElement('button');button.type='button';button.textContent='Inspect';button.setAttribute('aria-label',`Inspect ${event.journal==='operational'?'audit ':''}event ${event.body.sequence}`);button.onclick=()=>inspect(event);td.append(button);tr.append(td);$('events').append(tr);
    }
    if(!data.items.length){const tr=document.createElement('tr'),td=document.createElement('td');td.colSpan=6;td.textContent='No events match these filters. Clear the filters or widen the date range.';tr.append(td);$('events').append(tr);}
    const first=data.total?(data.page-1)*data.pageSize+1:0,last=Math.min(data.page*data.pageSize,data.total);
    $('event-count').textContent=`Showing ${first}–${last} of ${data.total} matching events · newest first`;
    $('page-status').textContent=`Page ${data.page} of ${data.totalPages}`;
    $('previous-page').disabled=data.page<=1;$('next-page').disabled=data.page>=data.totalPages;
  }finally{if(version===eventRequest)$('event-list').setAttribute('aria-busy','false');}
}
async function loadIncidents(){
 const version=++incidentRequest,params=new URLSearchParams(new FormData($('incident-filters')));params.set('page',incidentPage);params.set('pageSize',$('incident-size').value);
 $('incident-list').setAttribute('aria-busy','true');$('incident-previous').disabled=true;$('incident-next').disabled=true;
 try{
  const data=await api('incidents?'+params);if(version!==incidentRequest)return;
  incidentPage=data.page;incidentPages=data.totalPages;updateOptions('incident-type',data.types,'Any type');$('incidents').replaceChildren();
  for(const item of data.items){const tr=document.createElement('tr');for(const value of [item.time||'Unavailable',item.type,item.outcome]){const td=document.createElement('td');td.textContent=value;tr.append(td);}$('incidents').append(tr);}
  if(!data.items.length){const tr=document.createElement('tr'),td=document.createElement('td');td.colSpan=3;td.textContent='No incidents match these filters.';tr.append(td);$('incidents').append(tr);}
  const first=data.total?(data.page-1)*data.pageSize+1:0,last=Math.min(data.page*data.pageSize,data.total);
  $('incident-count').textContent=`Showing ${first}–${last} of ${data.total} incidents · newest first`;$('incident-page').textContent=`Page ${data.page} of ${data.totalPages}`;
  $('incident-previous').disabled=data.page<=1;$('incident-next').disabled=data.page>=data.totalPages;
 }finally{if(version===incidentRequest)$('incident-list').setAttribute('aria-busy','false');}
}
$('incident-filters').onsubmit=action(async()=>{incidentPage=1;await loadIncidents();});
$('incident-clear').onclick=action(async()=>{$('incident-filters').reset();incidentPage=1;await loadIncidents();});
$('incident-size').onchange=action(async()=>{incidentPage=1;await loadIncidents();});
$('incident-previous').onclick=action(async()=>{if(incidentPage>1){incidentPage--;await loadIncidents();}});
$('incident-next').onclick=action(async()=>{if(incidentPage<incidentPages){incidentPage++;await loadIncidents();}});
async function loadSections(){
 const data=await api('sections'),selected=$('export-scope').value,reviewSelected=$('review-section').value;
 $('section-list').replaceChildren();$('export-scope').replaceChildren();$('review-section').replaceChildren();
 for(const [value,label] of [['current','Current signer section'],['all','Full history']]){const option=document.createElement('option');option.value=value;option.textContent=label;$('export-scope').append(option);}
 const labels={active:'Active signer',pending_review:'Pending review',admin_reviewed:'Admin-reviewed'};
 for(const section of data.items){
  const tr=document.createElement('tr');for(const value of [`Section ${section.number}${section.current?' (current)':''}`,section.count,labels[section.trustState]]){const td=document.createElement('td');td.textContent=value;tr.append(td);}$('section-list').append(tr);
  const option=document.createElement('option');option.value=section.id;option.textContent=`Section ${section.number}: ${labels[section.trustState]}`;$('export-scope').append(option);
  if(section.trustState==='pending_review'&&section.count){const choice=document.createElement('option');choice.value=section.id;choice.textContent=`Section ${section.number} (${section.count} records)`;$('review-section').append(choice);}
 }
 if([...$('export-scope').options].some(o=>o.value===selected))$('export-scope').value=selected;
 if([...$('review-section').options].some(o=>o.value===reviewSelected))$('review-section').value=reviewSelected;
 $('section-review').hidden=!$('review-section').options.length;
}
$('section-review').onsubmit=action(async()=>{
 if(!$('review-investigated').checked)return;
 const input=Object.fromEntries(new FormData($('section-review')));
 const result=await credentials('Approve investigated section',proof=>api('sections/review',{...input,confirmation:'TRUST_SECTION',investigated:true,...proof}));
 if(!result)return;$('section-review').reset();$('message').textContent='Section marked trusted after admin investigation. Its key remains revoked.';await refresh();
});
async function refresh(){
  const status=await api('status');serverCapabilities=status.capabilities||{};
  $('status').textContent=`${status.events} journal events · Signer ${status.signerRevoked?'revoked':'active'}`;
  $('replace-signer').disabled=!status.signerRevoked;
  $('revoke').disabled=status.signerRevoked;
  $('key-replacement').hidden=!status.signerRevoked;
  if($('protected').hidden){if(!serverCapabilities.sanitizedIncidents)throw Error('Restart the server and refresh to load incident history.');await loadIncidents();return;}
  if(!serverCapabilities.evidenceUpload||!serverCapabilities.eventPagination||!serverCapabilities.mfa||!serverCapabilities.operatorMfa||!serverCapabilities.journalSections)throw Error('The backend is running older code. Stop it with Ctrl+C, run npm start again, then refresh this page.');
  await Promise.all([loadEvents(),loadSections()]);
}
async function enter(me){
  csrf=me.csrf;$('login').hidden=true;
  if(me.mfaSetupRequired||me.mfaRequired){
    mfaSession=me;$('dashboard').hidden=true;$('mfa-flow').hidden=false;$('mfa-backups').hidden=true;$('mfa-confirm').hidden=false;$('mfa-code').value='';
    $('mfa-enroll').hidden=!me.mfaSetupRequired;$('mfa-heading').textContent=me.mfaSetupRequired?(me.mfaEnabled?'Set up the replacement authenticator':'Set up your authenticator'):'Enter your authenticator code';$('mfa-instructions').textContent=me.mfaEnabled?'Scan this new QR, then enter a code from the newly added authenticator. Your old setup stays active until this is confirmed.':'Scan this code with your authenticator app.';
    if(me.mfaSetupRequired){const setup=await api('mfa/setup',{});$('mfa-qr').src=setup.qr;$('mfa-secret').textContent=setup.secret;}
    else {$('mfa-qr').removeAttribute('src');$('mfa-secret').textContent='';}
    $('mfa-code').focus();return;
  }
  $('mfa-flow').hidden=true;$('mfa-qr').removeAttribute('src');$('mfa-secret').textContent='';$('mfa-code').value='';$('mfa-backup-codes').textContent='';
  $('dashboard').hidden=false;$('protected').hidden=me.role==='viewer';$('incidents-panel').hidden=me.role!=='viewer';$('verification-notes').hidden=me.role==='viewer';$('admin').hidden=me.role!=='admin';$('identity').textContent=me.username+' · '+me.role;await refresh();
}
$('mfa-confirm').onsubmit=action(async()=>{
 const button=$('mfa-submit');button.disabled=true;
 try{
  const result=await api(mfaSession.mfaSetupRequired?'mfa/confirm':'mfa/verify',{code:$('mfa-code').value.trim()});csrf=result.csrf;$('message').textContent='';
  if(result.recoveryCodes){afterMfa=result;$('mfa-confirm').hidden=true;$('mfa-enroll').hidden=true;$('mfa-qr').removeAttribute('src');$('mfa-secret').textContent='';$('mfa-backups').hidden=false;$('mfa-backup-codes').textContent=result.recoveryCodes.join('\n');}
  else await enter(result);
 }finally{button.disabled=false;$('mfa-code').value='';}
});
$('mfa-download').onclick=()=>{const url=URL.createObjectURL(new Blob([$('mfa-backup-codes').textContent],{type:'text/plain'}));const a=document.createElement('a');a.href=url;a.download='repudiation-resolver-recovery-codes.txt';a.click();URL.revokeObjectURL(url);};
$('mfa-continue').onclick=action(async()=>{const me=afterMfa;afterMfa=null;await enter(me);});
$('mfa-cancel').onclick=action(async()=>{await api('logout',{});location.reload();});
function credentials(title,run){
 $('security-title').textContent=title;$('security-confirm').reset();$('security-error').textContent='';$('security-submit').disabled=false;$('security-cancel').disabled=false;
 $('security-hint').textContent=title==='Replace authenticator'?'Use your current authenticator or a saved recovery code. You will set up the replacement next.':'Enter your password and an unused authenticator or recovery code.';
 securityAction=run;$('security-dialog').showModal();$('security-password').focus();
 return new Promise(resolve=>{securityResolve=resolve;});
}
$('security-confirm').onsubmit=async e=>{
 e.preventDefault();if($('security-submit').disabled)return;
 const values={password:$('security-password').value,code:$('security-code').value.trim()};
 $('security-error').textContent='';$('security-submit').disabled=true;$('security-cancel').disabled=true;
 try{
  const result=await securityAction(values),resolve=securityResolve;securityResolve=null;securityAction=null;$('security-confirm').reset();$('security-dialog').close();resolve(result);
 }catch(err){$('security-error').textContent=err.message;$('security-code').value='';$('security-code').focus();}
 finally{$('security-submit').disabled=false;$('security-cancel').disabled=false;}
};
$('security-cancel').onclick=()=>$('security-dialog').close();
$('security-dialog').oncancel=e=>{if($('security-submit').disabled)e.preventDefault();};
$('security-dialog').onclose=()=>{if(securityResolve){securityResolve(null);securityResolve=null;}securityAction=null;$('security-confirm').reset();};
$('mfa-reset').onclick=action(async()=>{const result=await credentials('Replace authenticator',proof=>api('mfa/reset',proof));if(result){$('message').textContent='';await enter(result);}});
$('login').onsubmit=action(async()=>{const body=Object.fromEntries(new FormData($('login')));await enter(await api('login',body));$('login').reset();$('message').textContent='';});
$('logout').onclick=action(async()=>{await api('logout',{});location.reload();});
$('transaction').onsubmit=action(async()=>{const body=Object.fromEntries(new FormData($('transaction')));body.amount=Number(body.amount);body.requestId=crypto.randomUUID();const result=await api('transactions',body);inspect(result);$('message').textContent='';await refresh();});
$('settings').onsubmit=action(async()=>{const amountLimit=Number(new FormData($('settings')).get('amountLimit'));const result=await credentials('Update transaction limit',proof=>api('settings',{amountLimit,...proof}));if(!result)return;$('message').textContent='Limit updated';await refresh();});
$('revoke').onclick=action(async()=>{if(prompt('Revoke this potentially compromised key? Old signatures will be marked untrusted and new transactions blocked until key replacement. Type REVOKE to confirm.')!=='REVOKE')return;const result=await credentials('Revoke signer',proof=>api('revoke',{confirmation:'REVOKE',...proof}));if(!result)return;await refresh();});
function reportSelection(){const scope=$('export-scope').value;return scope==='all'||scope==='current'?{scope}:{scope:'section',sectionId:scope};}
$('verify').onclick=action(async()=>{inspect(await api('verify',reportSelection()));await refresh();});
$('export').onclick=action(async()=>{const params=new URLSearchParams(reportSelection());const evidence=await api('export?'+params);const url=URL.createObjectURL(new Blob([JSON.stringify(evidence,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='evidence.json';a.click();URL.revokeObjectURL(url);await refresh();});
function downloadJson(value,name){const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download=name;a.click();URL.revokeObjectURL(url);}
$('export-trust').onclick=action(async()=>{downloadJson(await api('trust'),'trusted-public-keys.json');$('message').textContent='Verification keys downloaded.';});
$('replace-signer').onclick=action(async()=>{
 const result=await credentials('Create replacement key',async proof=>{if(!confirm('Create a new key? Old revoked-key records will remain untrusted.'))return null;return api('replace-signer',{confirmation:'REPLACE',...proof});});if(!result)return;$('message').textContent='New signing key created. Old revoked-key records remain untrusted.';await refresh();
});
const issueMessages={
  CONTENT_ALTERED:'Content changed.',
  BAD_SIGNATURE:'Signature does not match.',
  BAD_TIMESTAMP:'Timestamp invalid.',
  CHAIN_BROKEN:'Record missing or out of order.',
  CLOCK_ANOMALY:'Unexpected record time.',
  BAD_CHECKPOINT:'Checkpoint signature invalid.',
  CHECKPOINT_MISMATCH:'History does not match the checkpoint.',
  SIGNER_REVOKED:'Signer revoked. Unconfirmed history is not trusted.',
  TRUST_STATUS_UNAVAILABLE:'Key status unavailable. Trust unknown.',
  KEY_STATUS_INVALID:'Key status invalid.',
  KEY_STATUS_STALE:'Key status expired. Download current verification keys.',
  UNKNOWN_SIGNER:'Signing key unknown.',
  SECTION_MISMATCH:'The report does not match its authenticated section boundaries.',
  CHECKPOINT_SCOPE_MISMATCH:'The retained checkpoint belongs to a different report scope.',
  MALFORMED_EVENT:'Record incomplete.',
  INVALID_EVIDENCE:'Unsupported or oversized evidence file.'
};
function showFileResult(result){
  $('file-result').hidden=false;
  $('file-verdict').textContent=result.valid?(result.trustBasis==='admin_review'?'Evidence verified (admin-reviewed)':'Evidence verified'):result.integrityValid?'Evidence intact, not trusted':'Evidence verification failed';
  $('file-summary').textContent=`${result.scope==='section'?'Selected section. ':''}${result.checked} events checked.${result.trustBasis==='admin_review'?' Trust includes an admin investigation approval.':''}${result.recoveredThrough?' A recovery checkpoint confirms events through '+result.recoveredThrough+'.':''}`;
  $('file-issues').replaceChildren();
  for(const issue of result.issues){
    const li=document.createElement('li'),isAudit=issue.code.startsWith('AUDIT_'),code=isAudit?issue.code.slice(6):issue.code;
    const where=issue.sequence===undefined?(isAudit?'Audit: ':''):`${isAudit?'Audit event':'Event'} ${issue.sequence}: `;
    li.textContent=where+(issueMessages[code]||'Integrity check failed.');
    $('file-issues').append(li);
  }
  $('file-issues').hidden=!result.issues.length;
  $('file-explanation').textContent=`Integrity: ${result.integrityValid?'passed':'failed'}. Trust: ${result.trustStatus||'unknown'}.${result.statusAsOf?' Key status as of '+result.statusAsOf+'.':''}`;
  $('file-technical').textContent=JSON.stringify(result,null,2);
  $('file-result').querySelector('details').open=false;
}
$('evidence-file').onchange=()=>{$('file-result').hidden=true;$('message').textContent='';};
$('evidence-upload').onsubmit=action(async()=>{
  if(!serverCapabilities.evidenceUpload)throw Error('Restart the server with npm start, then refresh this page to enable evidence uploads.');
  const file=$('evidence-file').files[0];
  $('file-result').hidden=true;
  if(!file)throw Error('Choose an exported evidence JSON file first.');
  if(!/\.json$/i.test(file.name))throw Error('Choose a file with a .json extension.');
  if(file.size>2*1024*1024)throw Error('The evidence file exceeds 2 MiB. Use the independent CLI for larger exports.');
  const button=$('verify-file');$('evidence-file').disabled=true;button.disabled=true;button.textContent='Verifying evidence…';$('evidence-upload').setAttribute('aria-busy','true');
  $('message').textContent='Reading and verifying the selected evidence file…';
  try{
    let contents;
    try{contents=await file.text();JSON.parse(contents);}catch{throw Error('This file contains invalid JSON. Check its syntax and choose it again.');}
    const res=await fetch('/api/verify-evidence',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:contents});
    const result=await res.json();
    if(!res.ok){const messages={PAYLOAD_TOO_LARGE:'The evidence exceeds 2 MiB. Use the independent CLI for larger exports.',RATE_LIMIT:'Too many verification requests. Wait one minute and try again.',ACCESS_DENIED:'Sign in as an operator or administrator, then try again.',INVALID_JSON:'The file contains invalid JSON.'};throw Error(messages[result.error]||'Evidence verification could not complete. Try again or use the independent CLI.');}
    showFileResult(result);$('message').textContent='';
    await refresh();
  }finally{$('evidence-file').disabled=false;button.disabled=false;button.textContent='Verify evidence file';$('evidence-upload').setAttribute('aria-busy','false');}
});
$('event-filters').onsubmit=action(async()=>{eventPage=1;await loadEvents();});
$('clear-filters').onclick=action(async()=>{$('event-filters').reset();eventPage=1;await loadEvents();});
$('page-size').onchange=action(async()=>{eventPage=1;await loadEvents();});
$('previous-page').onclick=action(async()=>{if(eventPage>1){eventPage--;await loadEvents();}});
$('next-page').onclick=action(async()=>{if(eventPage<eventTotalPages){eventPage++;await loadEvents();}});
api('me').then(enter).catch(err=>{if(err.code!=='ACCESS_DENIED')$('message').textContent=err.message;});
