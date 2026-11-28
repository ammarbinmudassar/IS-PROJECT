import assert from 'node:assert/strict';
import {authenticator} from '../src/mfa.js';
export async function enrollMfa(request,headers){
 const setupResponse=await request('mfa/setup',{},headers);assert.equal(setupResponse.status,200);const setup=await setupResponse.json();
 const response=await request('mfa/confirm',{code:authenticator(setup.secret).generate()},headers);assert.equal(response.status,200);const session=await response.json();
 return {headers:{Cookie:response.headers.get('set-cookie').split(';')[0],'X-CSRF-Token':session.csrf},codes:session.recoveryCodes,secret:setup.secret};
}
