import {readFileSync,writeFileSync,existsSync,chmodSync} from 'node:fs';
import {resolve} from 'node:path';
import {randomBytes,createCipheriv,createDecipheriv,createHash} from 'node:crypto';
import {TOTP,Secret} from 'otpauth';
export const authenticator=(secret,username='admin')=>new TOTP({issuer:'Repudiation Resolver',label:username,algorithm:'SHA1',digits:6,period:30,secret});
const fail=(code,status=401)=>Object.assign(new Error(code),{code,status});
const digest=value=>createHash('sha256').update(value).digest('hex');
export function openMfa(store){
 const {db}=store;
 db.exec(`CREATE TABLE IF NOT EXISTS mfa(user_id INTEGER PRIMARY KEY REFERENCES users(id),secret TEXT NOT NULL,last_counter INTEGER NOT NULL,recovery TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,blocked_until INTEGER NOT NULL DEFAULT 0);`);
 const file=resolve(store.dir,'mfa-encryption.key');
 if(!existsSync(file)){
  if(db.prepare('SELECT 1 FROM mfa LIMIT 1').get())throw Error('MFA encryption key missing: restore matching backup');
  writeFileSync(file,randomBytes(32),{mode:0o600,flag:'wx'});
 }
 chmodSync(file,0o600);const key=readFileSync(file);if(key.length!==32)throw Error('Invalid MFA encryption key');
 const encrypt=(secret,id)=>{const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);cipher.setAAD(Buffer.from(String(id)));const data=Buffer.concat([cipher.update(secret,'utf8'),cipher.final()]);return [iv,cipher.getAuthTag(),data].map(b=>b.toString('base64')).join('.');};
 const decrypt=(value,id)=>{const [iv,tag,data]=value.split('.').map(v=>Buffer.from(v,'base64'));const decipher=createDecipheriv('aes-256-gcm',key,iv);decipher.setAAD(Buffer.from(String(id)));decipher.setAuthTag(tag);return Buffer.concat([decipher.update(data),decipher.final()]).toString('utf8');};
 const enabled=id=>Boolean(db.prepare('SELECT 1 FROM mfa WHERE user_id=?').get(id));
 function counter(secret,code,after=-1,now=Date.now()){
  if(typeof code!=='string'||!/^\d{6}$/.test(code))return null;
  const delta=authenticator(secret).validate({token:code,timestamp:now,window:1});
  const value=Math.floor(now/30000)+(delta??0);return delta===null||value<=after?null:value;
 }
 function begin(username){const secret=new Secret({size:20}).base32;return {secret,uri:authenticator(secret,username).toString()};}
 function enable(id,secret,code){
  const n=counter(secret,code);if(n===null)throw fail('INVALID_MFA_CODE');
  const codes=Array.from({length:8},()=>randomBytes(8).toString('hex'));
  db.prepare('INSERT INTO mfa(user_id,secret,last_counter,recovery) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET secret=excluded.secret,last_counter=excluded.last_counter,recovery=excluded.recovery,attempts=0,blocked_until=0').run(id,encrypt(secret,id),n,JSON.stringify(codes.map(digest)));
  return codes;
 }
 function verify(id,code){
  let result;
  store.atomic(()=>{
   const row=db.prepare('SELECT * FROM mfa WHERE user_id=?').get(id),now=Date.now();
   if(!row){result='MFA_SETUP_REQUIRED';return;}
   if(row.blocked_until>now){result='MFA_LOCKED';return;}
   const n=counter(decrypt(row.secret,id),code,row.last_counter,now);
   const recovery=JSON.parse(row.recovery),hash=typeof code==='string'&&/^[a-f0-9]{16}$/i.test(code)?digest(code.toLowerCase()):null,index=recovery.indexOf(hash);
   if(n===null&&index<0){const attempts=row.blocked_until?1:row.attempts+1;db.prepare('UPDATE mfa SET attempts=?,blocked_until=? WHERE user_id=?').run(attempts,attempts>=5?now+300000:0,id);result='INVALID_MFA_CODE';return;}
   if(index>=0)recovery.splice(index,1);
   db.prepare('UPDATE mfa SET last_counter=?,recovery=?,attempts=0,blocked_until=0 WHERE user_id=?').run(n??row.last_counter,JSON.stringify(recovery),id);
  });
  if(result)throw fail(result,result==='MFA_LOCKED'?429:401);
 }
 return {enabled,begin,enable,verify};
}
