import {compactTrust} from './formats.js';
import { DatabaseSync } from 'node:sqlite';
import { mkdirSync, existsSync, readFileSync, writeFileSync, chmodSync, renameSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { keys, makeEvent, signature, verifyEvidence, verifyEventChain, keyId, valid } from './security.js';
export function openStore(dir=process.env.DATA_DIR||'data') {
  dir=resolve(dir); mkdirSync(dir,{recursive:true,mode:0o700}); chmodSync(dir,0o700);
  const file=resolve(dir,'keys.json');
  if (!existsSync(file)) {
    if (existsSync(resolve(dir,'journal.sqlite'))) throw new Error('Signing keys missing: restore matching backup');
    writeFileSync(file,JSON.stringify({signer:keys(),timestamp:keys()}),{mode:0o600,flag:'wx'});
  }
  const secrets=JSON.parse(readFileSync(file,'utf8'));
  const auditFile=resolve(dir,'audit-keys.json');
  if (!existsSync(auditFile)) {
    if (existsSync(resolve(dir,'journal.sqlite'))) {
      const existing=new DatabaseSync(resolve(dir,'journal.sqlite'),{readOnly:true});
      try {
        if(existing.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_events'").get() && existing.prepare('SELECT 1 FROM audit_events LIMIT 1').get()) throw new Error('Audit signing keys missing: restore matching backup');
      } finally { existing.close(); }
    }
    writeFileSync(auditFile,JSON.stringify(keys()),{mode:0o600,flag:'wx'});
  }
  const auditKeys=JSON.parse(readFileSync(auditFile,'utf8'));

  const db=new DatabaseSync(resolve(dir,'journal.sqlite')); chmodSync(resolve(dir,'journal.sqlite'),0o600);
  db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
  CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,password TEXT NOT NULL,role TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS events(sequence INTEGER PRIMARY KEY,event TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS audit_events(sequence INTEGER PRIMARY KEY,event TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS requests(request_id TEXT PRIMARY KEY,event_sequence INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1),amount_limit INTEGER NOT NULL,version INTEGER NOT NULL,revoked INTEGER NOT NULL);
  INSERT OR IGNORE INTO settings VALUES(1,100000,1,0);
  CREATE TRIGGER IF NOT EXISTS no_event_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;
  CREATE TRIGGER IF NOT EXISTS no_event_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;
  CREATE TRIGGER IF NOT EXISTS no_audit_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT,'append only'); END;
  CREATE TRIGGER IF NOT EXISTS no_audit_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT,'append only'); END;`);
  db.exec(`CREATE TABLE IF NOT EXISTS signing_keys(key_id TEXT PRIMARY KEY,public_key TEXT NOT NULL,key_file TEXT NOT NULL,status TEXT NOT NULL,created_at TEXT NOT NULL,revoked_at TEXT);
  CREATE TABLE IF NOT EXISTS key_state(id INTEGER PRIMARY KEY CHECK(id=1),current_id TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS recoveries(id INTEGER PRIMARY KEY,certificate TEXT NOT NULL);
  CREATE TRIGGER IF NOT EXISTS no_recovery_update BEFORE UPDATE ON recoveries BEGIN SELECT RAISE(ABORT,'append only'); END;
  CREATE TRIGGER IF NOT EXISTS no_recovery_delete BEFORE DELETE ON recoveries BEGIN SELECT RAISE(ABORT,'append only'); END;`);
  db.exec(`CREATE TABLE IF NOT EXISTS journal_sections(signer_id TEXT PRIMARY KEY,start_sequence INTEGER NOT NULL,previous TEXT NOT NULL,end_sequence INTEGER,head TEXT);
  CREATE TABLE IF NOT EXISTS section_reviews(signer_id TEXT PRIMARY KEY,certificate TEXT NOT NULL);
  CREATE TRIGGER IF NOT EXISTS no_section_delete BEFORE DELETE ON journal_sections BEGIN SELECT RAISE(ABORT,'append only'); END;
  CREATE TRIGGER IF NOT EXISTS close_section_only BEFORE UPDATE ON journal_sections WHEN OLD.end_sequence IS NOT NULL OR NEW.end_sequence IS NULL OR NEW.signer_id<>OLD.signer_id OR NEW.start_sequence<>OLD.start_sequence OR NEW.previous<>OLD.previous BEGIN SELECT RAISE(ABORT,'section immutable'); END;
  CREATE TRIGGER IF NOT EXISTS no_review_update BEFORE UPDATE ON section_reviews BEGIN SELECT RAISE(ABORT,'append only'); END;
  CREATE TRIGGER IF NOT EXISTS no_review_delete BEFORE DELETE ON section_reviews BEGIN SELECT RAISE(ABORT,'append only'); END;`);
  const legacyId=keyId(secrets.signer.publicKey);
  db.prepare('INSERT OR IGNORE INTO signing_keys VALUES(?,?,?,?,?,NULL)').run(legacyId,secrets.signer.publicKey,'keys.json','active',new Date().toISOString());
  db.prepare('INSERT OR IGNORE INTO key_state VALUES(1,?)').run(legacyId);
  const current=()=>db.prepare('SELECT * FROM signing_keys WHERE key_id=(SELECT current_id FROM key_state WHERE id=1)').get();
  const transactionPrivate=()=>{
    const k=current(),data=k.key_file==='keys.json'?secrets.signer:JSON.parse(readFileSync(resolve(dir,k.key_file),'utf8'));
    if(data.publicKey!==k.public_key || keyId(data.publicKey)!==k.key_id)throw new Error('Signing key does not match the journal registry');
    return data.privateKey;
  };
  if(db.prepare('SELECT revoked FROM settings WHERE id=1').get().revoked)db.prepare("UPDATE signing_keys SET status='revoked',revoked_at=COALESCE(revoked_at,?) WHERE key_id=?").run(new Date().toISOString(),current().key_id);
  if(current().status==='revoked')db.prepare('UPDATE settings SET revoked=1 WHERE id=1').run();
  transactionPrivate();
  const sectionRow=id=>db.prepare('SELECT signer_id AS id,start_sequence AS startSequence,previous,end_sequence AS endSequence,head FROM journal_sections WHERE signer_id=?').get(id);
  function startSection(id){
    const row=db.prepare('SELECT event FROM events ORDER BY sequence DESC LIMIT 1').get(),last=row?JSON.parse(row.event):null;
    db.prepare('INSERT INTO journal_sections VALUES(?,?,?,NULL,NULL)').run(id,(last?.body.sequence||0)+1,last?.hash||'0'.repeat(64));
  }
  // Preserve existing signed receipts. Old epochs acquire immutable boundaries once on migration.
  for(const k of db.prepare('SELECT key_id,status FROM signing_keys ORDER BY rowid').all())if(!sectionRow(k.key_id)){
    const first=db.prepare("SELECT event FROM events WHERE COALESCE(json_extract(event,'$.body.signerId'),?)=? ORDER BY sequence LIMIT 1").get(legacyId,k.key_id);
    const last=db.prepare("SELECT event FROM events WHERE COALESCE(json_extract(event,'$.body.signerId'),?)=? ORDER BY sequence DESC LIMIT 1").get(legacyId,k.key_id);
    if(first){const a=JSON.parse(first.event),b=JSON.parse(last.event);db.prepare('INSERT INTO journal_sections VALUES(?,?,?,?,?)').run(k.key_id,a.body.sequence,a.body.previous,k.status==='revoked'?b.body.sequence:null,k.status==='revoked'?b.hash:null);}
    else {startSection(k.key_id);if(k.status==='revoked'){const section=sectionRow(k.key_id);db.prepare('UPDATE journal_sections SET end_sequence=?,head=? WHERE signer_id=?').run(section.startSequence-1,section.previous,k.key_id);}}
  }
  function closeSection(id){
    const section=sectionRow(id);if(section.endSequence!==null)return;
    const row=db.prepare('SELECT event FROM events WHERE sequence>=? ORDER BY sequence DESC LIMIT 1').get(section.startSequence),last=row?JSON.parse(row.event):null;
    db.prepare('UPDATE journal_sections SET end_sequence=?,head=? WHERE signer_id=?').run(last?.body.sequence??section.startSequence-1,last?.hash||section.previous,id);
  }
  function sections(){
    const last=db.prepare('SELECT COALESCE(MAX(sequence),0) AS n FROM events').get().n;
    return db.prepare('SELECT signer_id FROM journal_sections ORDER BY start_sequence,rowid').all().map((row,index)=>{
      const section=sectionRow(row.signer_id),k=db.prepare('SELECT status FROM signing_keys WHERE key_id=?').get(section.id),review=db.prepare('SELECT certificate FROM section_reviews WHERE signer_id=?').get(section.id);
      const end=section.endSequence??last;
      return {...section,number:index+1,current:section.id===current().key_id,count:Math.max(0,end-section.startSequence+1),endSequence:end,trustState:k.status==='active'?'active':review?'admin_reviewed':'pending_review',review:review?JSON.parse(review.certificate).body:null};
    });
  }

  function publicTrust() {
    const k=current();
    const rows=db.prepare('SELECT key_id AS id, public_key AS publicKey,status,created_at AS createdAt,revoked_at AS revokedAt FROM signing_keys ORDER BY rowid').all().map(row=>row.revokedAt===null?(({revokedAt,...rest})=>rest)(row):row);
    if(setting().revoked){const active=rows.find(r=>r.id===k.key_id);active.status='revoked';}
    const body={issuedAt:new Date().toISOString(),legacySignerId:legacyId,currentSignerId:k.key_id,keys:rows,sections:db.prepare('SELECT signer_id AS id,start_sequence AS startSequence,previous,end_sequence AS endSequence,head FROM journal_sections ORDER BY start_sequence,rowid').all(),reviews:db.prepare('SELECT certificate FROM section_reviews ORDER BY rowid').all().map(r=>JSON.parse(r.certificate)),recoveries:db.prepare('SELECT certificate FROM recoveries ORDER BY id').all().map(r=>JSON.parse(r.certificate))};
    return {signer:k.public_key,timestamp:secrets.timestamp.publicKey,auditSigner:auditKeys.publicKey,keyStatus:{body,signature:signature(body,auditKeys.privateKey)}};
  }
  function exportTrust(){const t=compactTrust(publicTrust());const file=resolve(dir,'public-keys.json');writeFileSync(file+'.tmp',JSON.stringify(t,null,2),{mode:0o600});renameSync(file+'.tmp',file);return t;}
  const events=()=>db.prepare('SELECT event FROM events ORDER BY sequence').all().map(r=>JSON.parse(r.event));
  const auditEvents=()=>db.prepare('SELECT event FROM audit_events ORDER BY sequence').all().map(r=>JSON.parse(r.event));
  const setting=()=>db.prepare('SELECT amount_limit AS amountLimit,version,revoked FROM settings WHERE id=1').get();
  function append(actor,action,data) {
    if(setting().revoked) throw Object.assign(new Error('Signer revoked; restore through recovery procedure'),{status:503,code:'SIGNER_REVOKED'});
    return appendTo('events',transactionPrivate(),actor,action,data);
  }
  function appendAudit(actor,action,data) { return appendTo('audit_events',auditKeys.privateKey,actor,action,data); }
  function appendTo(table,key,actor,action,data) {
    const last=db.prepare(`SELECT event FROM ${table} ORDER BY sequence DESC LIMIT 1`).get();
    const old=last?JSON.parse(last.event):null;
    const time=new Date().toISOString();
    if(old && Date.parse(time)<Date.parse(old.body.time)) throw Object.assign(new Error('Clock moved backwards'),{status:503,code:'CLOCK_ANOMALY'});
    const e=makeEvent({sequence:(old?.body.sequence||0)+1,previous:old?.hash||'0'.repeat(64),time,actor,action,data,engine:'1',...(table==='events'?{signerId:current().key_id}:{})},key,secrets.timestamp.privateKey);
    db.prepare(`INSERT INTO ${table} VALUES(?,?)`).run(e.body.sequence,JSON.stringify(e)); return e;
  }
  const combinedEvents="SELECT sequence,event,'transaction' AS journal FROM events UNION ALL SELECT sequence,event,'operational' AS journal FROM audit_events";
  function queryEvents({page=1,pageSize=10,action='',decision='',actor='',journal='',q='',from='',to=''}={}) {
    const clauses=[],values=[];
    const filter=(sql,value)=>{clauses.push(sql);values.push(value);};
    if(action)filter("json_extract(event,'$.body.action')=?",action);
    if(decision==='RECORDED')clauses.push("json_extract(event,'$.body.data.decision') IS NULL");
    else if(decision)filter("json_extract(event,'$.body.data.decision')=?",decision);
    if(actor)filter("json_extract(event,'$.body.actor')=?",actor);
    if(journal)filter('journal=?',journal);
    if(from)filter("substr(json_extract(event,'$.body.time'),1,10)>=?",from);
    if(to)filter("substr(json_extract(event,'$.body.time'),1,10)<=?",to);
    if(q)filter("instr(lower(CAST(sequence AS TEXT)||' '||COALESCE(json_extract(event,'$.body.actor'),'')||' '||COALESCE(json_extract(event,'$.body.action'),'')||' '||COALESCE(json_extract(event,'$.body.data.reference'),'')||' '||COALESCE(json_extract(event,'$.body.data.requestId'),'')||' '||COALESCE(json_extract(event,'$.body.data.code'),'')),lower(?))>0",q);
    const where=clauses.length?' WHERE '+clauses.join(' AND '):'';
    const source=`WITH combined AS (${combinedEvents})`;
    const total=db.prepare(`${source} SELECT COUNT(*) AS count FROM combined${where}`).get(...values).count;
    const totalPages=Math.max(1,Math.ceil(total/pageSize));page=Math.min(page,totalPages);
    const rows=db.prepare(`${source} SELECT event,journal FROM combined${where} ORDER BY json_extract(event,'$.body.time') DESC,sequence DESC,journal ASC LIMIT ? OFFSET ?`).all(...values,pageSize,(page-1)*pageSize);
    const options=field=>db.prepare(`${source} SELECT DISTINCT json_extract(event,'$.body.${field}') AS value FROM combined ORDER BY value`).all().map(r=>r.value).filter(v=>typeof v==='string');
    return {items:rows.map(r=>({...JSON.parse(r.event),journal:r.journal})),page,pageSize,total,totalPages,actions:options('action'),actors:options('actor')};
  }
  function queryIncidents({page=1,pageSize=10,type='',outcome='',from='',to=''}={}) {
    // Project only allowlisted summaries before filtering: hidden record fields cannot be searched.
    const source=`WITH combined AS (${combinedEvents}), classified AS (
      SELECT journal,sequence,strftime('%Y-%m-%dT%H:%M:%fZ',json_extract(event,'$.body.time')) AS time,
      CASE
        WHEN json_extract(event,'$.body.action')='TRANSACTION' AND json_extract(event,'$.body.data.decision')='DENIED' THEN 'Transaction denied'
        WHEN json_extract(event,'$.body.action')='ACCESS_DENIED' THEN 'Access blocked'
        WHEN json_extract(event,'$.body.action')='LOGIN_FAILED' THEN 'Sign-in failed'
        WHEN json_extract(event,'$.body.action')='FAILURE' THEN 'Request failed'
        WHEN json_extract(event,'$.body.action') IN ('VERIFICATION','EVIDENCE_VERIFICATION') AND json_extract(event,'$.body.data.valid')=0 THEN 'Verification failed'
        WHEN json_extract(event,'$.body.action')='SIGNER_REVOKED' THEN 'Signer revoked'
        WHEN json_extract(event,'$.body.action') IN ('SIGNER_REPLACED','KEY_RECOVERED') THEN 'Signer replaced'
        WHEN json_extract(event,'$.body.action') IN ('API_RATE_LIMIT','LOGIN_RATE_LIMIT','EVIDENCE_RATE_LIMIT','RECOVERY_RATE_LIMIT','MFA_RATE_LIMIT') THEN 'Rate limit reached'
      END AS type FROM combined
    ), incidents AS (SELECT journal,sequence,time,type,CASE
      WHEN type IN ('Transaction denied','Access blocked','Rate limit reached') THEN 'Blocked'
      WHEN type='Signer revoked' THEN 'Attention'
      WHEN type='Signer replaced' THEN 'Updated'
      ELSE 'Failed' END AS outcome FROM classified WHERE type IS NOT NULL)`;
    const clauses=[],values=[];
    for(const [field,value] of [['type',type],['outcome',outcome]])if(value){clauses.push(field+'=?');values.push(value);}
    if(from){clauses.push('substr(time,1,10)>=?');values.push(from);}
    if(to){clauses.push('substr(time,1,10)<=?');values.push(to);}
    const where=clauses.length?' WHERE '+clauses.join(' AND '):'';
    const total=db.prepare(`${source} SELECT COUNT(*) AS count FROM incidents${where}`).get(...values).count;
    const totalPages=Math.max(1,Math.ceil(total/pageSize));page=Math.min(page,totalPages);
    const rows=db.prepare(`${source} SELECT time,type,outcome FROM incidents${where} ORDER BY time DESC,sequence DESC,journal ASC LIMIT ? OFFSET ?`).all(...values,pageSize,(page-1)*pageSize);
    return {items:rows.map(r=>({time:r.time,type:r.type,outcome:r.outcome})),page,pageSize,total,totalPages,
      types:db.prepare(`${source} SELECT DISTINCT type FROM incidents ORDER BY type`).all().map(r=>r.type)};
  }
  const countEvents=()=>db.prepare('SELECT (SELECT COUNT(*) FROM events)+(SELECT COUNT(*) FROM audit_events) AS count').get().count;
  function snapshot(list,key,extra={}) {
    const body={count:list.length,head:list.at(-1)?.hash||extra.previous||'0'.repeat(64),...extra};
    return {format:'repudiation-resolver/1',events:list,checkpoint:{body,signature:signature(body,key)}};
  }
  function bundle(sectionId) {
    const auditTrail=snapshot(auditEvents(),auditKeys.privateKey),revoked=Boolean(setting().revoked);
    if(sectionId){
      const section=sectionRow(sectionId);if(!section)throw Object.assign(new Error('Section not found'),{status:404,code:'NOT_FOUND'});
      const end=section.endSequence??db.prepare('SELECT COALESCE(MAX(sequence),0) AS n FROM events').get().n;
      const list=db.prepare('SELECT event FROM events WHERE sequence>=? AND sequence<=? ORDER BY sequence').all(section.startSequence,end).map(r=>JSON.parse(r.event));
      const active=sectionId===current().key_id&&!revoked;
      return {...snapshot(list,active?transactionPrivate():auditKeys.privateKey,{scope:'section',sectionId,startSequence:section.startSequence,previous:section.previous,signerId:sectionId,...(!active?{keyRole:'audit'}:{}),auditCount:auditTrail.checkpoint.body.count,auditHead:auditTrail.checkpoint.body.head}),auditTrail};
    }
    return {...snapshot(events(),revoked?auditKeys.privateKey:transactionPrivate(),{signerId:current().key_id,...(revoked?{keyRole:'audit'}:{}),auditCount:auditTrail.checkpoint.body.count,auditHead:auditTrail.checkpoint.body.head}),auditTrail};
  }
  function reviewSection(actor,id,reason,reference){
    let certificate;
    atomic(()=>{
      const section=sectionRow(id),k=db.prepare('SELECT status FROM signing_keys WHERE key_id=?').get(id);
      const bad=code=>Object.assign(new Error(code),{status:409,code});
      if(!section||k?.status!=='revoked'||section.endSequence===null)throw bad('SECTION_NOT_REVOKED');
      if(section.endSequence<section.startSequence)throw bad('EMPTY_SECTION');
      if(db.prepare('SELECT 1 FROM section_reviews WHERE signer_id=?').get(id))throw bad('SECTION_ALREADY_REVIEWED');
      const report=bundle(id),trust=publicTrust(),check=verifyEventChain(report.events,trust,trust.keyStatus.body,Date.now(),{startSequence:section.startSequence,previous:section.previous});
      if(check.issues.length||check.head!==section.head||check.checked!==section.endSequence-section.startSequence+1||report.events.some(e=>(e.body.signerId||legacyId)!==id))throw bad('SECTION_INTEGRITY_FAILED');
      const body={sectionId:id,startSequence:section.startSequence,endSequence:section.endSequence,previous:section.previous,head:section.head,basis:'ADMIN_INVESTIGATION',actor,time:new Date().toISOString(),reason,reference};
      certificate={body,signature:signature(body,auditKeys.privateKey)};
      db.prepare('INSERT INTO section_reviews VALUES(?,?)').run(id,JSON.stringify(certificate));
      appendAudit(actor,'SECTION_REVIEWED',{sectionId:id,reference,decision:'trusted_after_investigation'});
    });exportTrust();return certificate;
  }
  function revoke(actor) {
    atomic(()=>{
      if(setting().revoked)throw Object.assign(new Error('Already revoked'),{status:409,code:'ALREADY_REVOKED'});
      closeSection(current().key_id);
      appendAudit(actor,'SIGNER_REVOKED',{signerId:current().key_id,reason:'Signing key may be compromised'});
      db.prepare("UPDATE signing_keys SET status='revoked',revoked_at=? WHERE key_id=?").run(new Date().toISOString(),current().key_id);
      db.prepare('UPDATE settings SET revoked=1 WHERE id=1').run();
    });return exportTrust();
  }
  function recover(actor,checkpoint) {
    const bad=(code,status=400)=>Object.assign(new Error(code),{status,code});
    let certificate;
    atomic(()=>{
      if(!setting().revoked)throw bad('REVOKE_FIRST',409);
      const old=current(),cp=checkpoint?.body;
      if(!cp||!Number.isSafeInteger(cp.count)||cp.count<1||typeof cp.head!=='string'||!/^[a-f0-9]{64}$/.test(cp.head)||checkpoint.body.keyRole==='audit'||(cp.signerId&&cp.signerId!==old.key_id)||!valid(cp,checkpoint.signature,old.public_key))throw bad('INVALID_RECOVERY_CHECKPOINT');
      const total=db.prepare('SELECT COUNT(*) AS count FROM events').get().count;
      const anchorRow=db.prepare('SELECT event FROM events WHERE sequence=?').get(cp.count);
      if(cp.count>total||!anchorRow||JSON.parse(anchorRow.event).hash!==cp.head)throw bad('RECOVERY_CHECKPOINT_MISMATCH',409);
      const trust=publicTrust();
      function* prefix(){for(const row of db.prepare('SELECT event FROM events WHERE sequence<=? ORDER BY sequence').iterate(cp.count))yield JSON.parse(row.event);}
      const integrity=verifyEventChain(prefix(),trust,trust.keyStatus.body);
      if(integrity.issues.length||integrity.checked!==cp.count)throw bad('RECOVERY_INTEGRITY_FAILED',409);
      const pair=keys(),id=keyId(pair.publicKey),file='signer-'+id+'.json';
      // Publish key material before its registry transaction; a rollback leaves only an unused file.
      writeFileSync(resolve(dir,file),JSON.stringify(pair),{mode:0o600,flag:'wx'});
      const time=new Date().toISOString();
      db.prepare("UPDATE signing_keys SET status='revoked',revoked_at=COALESCE(revoked_at,?) WHERE key_id=?").run(time,old.key_id);
      db.prepare('INSERT INTO signing_keys VALUES(?,?,?,?,?,NULL)').run(id,pair.publicKey,file,'active',time);
      const body={oldSignerId:old.key_id,newSignerId:id,signerIds:integrity.signerIds,count:cp.count,head:cp.head,time,actor,basis:'ADMIN_RETAINED_CHECKPOINT'};
      certificate={body,signature:signature(body,pair.privateKey)};
      db.prepare('INSERT INTO recoveries(certificate) VALUES(?)').run(JSON.stringify(certificate));
      closeSection(old.key_id);startSection(id);
      db.prepare('UPDATE key_state SET current_id=? WHERE id=1').run(id);
      db.prepare('UPDATE settings SET revoked=0 WHERE id=1').run();
      appendAudit(actor,'KEY_RECOVERED',{oldSignerId:old.key_id,newSignerId:id,confirmedCount:cp.count,unconfirmedCount:total-cp.count});
    });
    exportTrust();return certificate;
  }
  function replaceSigner(actor) {
    let id;
    atomic(()=>{
      if(!setting().revoked)throw Object.assign(new Error('Revoke first'),{status:409,code:'REVOKE_FIRST'});
      const old=current(),pair=keys(),time=new Date().toISOString();id=keyId(pair.publicKey);
      const file='signer-'+id+'.json';writeFileSync(resolve(dir,file),JSON.stringify(pair),{mode:0o600,flag:'wx'});
      db.prepare("INSERT INTO signing_keys VALUES(?,?,?,?,?,NULL)").run(id,pair.publicKey,file,'active',time);
      closeSection(old.key_id);startSection(id);
      db.prepare('UPDATE key_state SET current_id=? WHERE id=1').run(id);
      db.prepare('UPDATE settings SET revoked=0 WHERE id=1').run();
      appendAudit(actor,'SIGNER_REPLACED',{oldSignerId:old.key_id,newSignerId:id,historyConfirmed:false});
    });exportTrust();return {signerId:id,historyConfirmed:false};
  }
  function atomic(fn) { db.exec('BEGIN IMMEDIATE'); try {const r=fn();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;} }
  exportTrust();
  return {db,dir,get trust(){return publicTrust();},exportTrust,revoke,recover,replaceSigner,events,auditEvents,setting,append,appendAudit,queryEvents,queryIncidents,countEvents,bundle,sections,reviewSection,atomic,health:sectionId=>verifyEvidence(bundle(sectionId),publicTrust())};
}
export function passwordHash(password) { const salt=randomBytes(16).toString('hex');return salt+':'+scryptSync(password,salt,64).toString('hex'); }
export function passwordValid(password,stored) { const [salt,digest]=stored.split(':');return timingSafeEqual(scryptSync(password,salt,64),Buffer.from(digest,'hex')); }
