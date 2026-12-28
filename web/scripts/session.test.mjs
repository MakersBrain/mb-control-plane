import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';
test('login clears renewal state and fences old requests and refreshes', async () => {
 const server=await createServer({configFile:false,plugins:[svelte()],server:{middlewareMode:true},appType:'custom'});
 const savedFetch=globalThis.fetch,savedStorage=globalThis.sessionStorage,entries=new Map();
 globalThis.sessionStorage={getItem:k=>entries.get(k)??null,setItem:(k,v)=>entries.set(k,v),removeItem:k=>entries.delete(k)};
 try {
  const auth=await server.ssrLoadModule('/src/lib/session.svelte.ts');
  auth.session.lost=true;auth.session.error='expired';
  auth.adopt({access_token:'fresh',expires_in:300});
  assert.equal(auth.session.lost,false);assert.equal(auth.session.error,'');
  let finish;
  globalThis.fetch=()=>new Promise(resolve=>{finish=resolve});
  const request=auth.request('/v1/me');
  await new Promise(resolve=>setImmediate(resolve));
  auth.adopt({access_token:'new-login',expires_in:300});
  finish(new Response('{"error":"unauthorized"}',{status:401}));
  await assert.rejects(request,/unauthorized/);assert.equal(auth.session.lost,false);
  auth.adopt({access_token:'expired',expires_in:0,refresh_token:'old-refresh'});
  const pending=auth.bearer();
  await new Promise(resolve=>setImmediate(resolve));
  auth.adopt({access_token:'callback-token',expires_in:300,refresh_token:'new-refresh'});
  finish(new Response('{}',{status:400}));
  assert.equal(await pending,'callback-token');assert.equal(auth.session.lost,false);
  assert.equal(entries.get('mb.members.refresh-token'),'new-refresh');
  const sent=[];
  globalThis.fetch=async(_url,init)=>{sent.push(new Headers(init.headers));return new Response('{}',{status:200})};
  auth.adopt({access_token:'paired-access',id_token:'paired-proof',expires_in:300});
  await auth.request('/v1/me');await auth.operation('getV1Me');await auth.download('/v1/privacy/export');
  for(const headers of sent){assert.equal(headers.get('authorization'),'Bearer paired-access');assert.equal(headers.get('x-control-authentication-proof'),'paired-proof')}
  sent.length=0;
  auth.adopt({access_token:'rotated-access',expires_in:300});
  assert.equal(auth.currentIdToken(),null);
  await auth.request('/v1/me');await auth.operation('getV1Me');await auth.download('/v1/privacy/export');
  for(const headers of sent){assert.equal(headers.get('authorization'),'Bearer rotated-access');assert.equal(headers.get('x-control-authentication-proof'),null)}
  globalThis.fetch=async()=>new Response('{"error":"unauthorized"}',{status:401});
  await assert.rejects(auth.request('/v1/me'));assert.equal(auth.session.lost,true);
 } finally {globalThis.fetch=savedFetch;globalThis.sessionStorage=savedStorage;await server.close()}
});

// Rauthy 0.38 ends the whole sign-in when a refresh token is used before its nbf,
// and a reloaded page always starts without an access token.
test('a reloaded page renews only once the refresh token is due', async (context) => {
 const server=await createServer({configFile:false,plugins:[svelte()],server:{middlewareMode:true},appType:'custom'});
 const savedFetch=globalThis.fetch,savedStorage=globalThis.sessionStorage,entries=new Map();
 globalThis.sessionStorage={getItem:k=>entries.get(k)??null,setItem:(k,v)=>entries.set(k,String(v)),removeItem:k=>entries.delete(k)};
 context.mock.timers.enable({apis:['Date'],now:1_800_000_000_000});
 try {
  const oidc=await server.ssrLoadModule('/src/lib/oidc.ts');
  // The server's clock is an hour ahead: only the distance from iat to nbf counts.
  const part=(value)=>Buffer.from(JSON.stringify(value)).toString('base64url');
  const issued=1_800_003_600,jwt=(claims)=>`${part({alg:'EdDSA'})}.${part(claims)}.signature`;
  let sent=0;
  globalThis.fetch=async()=>{sent++;return new Response('{"access_token":"renewed","expires_in":300}',{status:200})};
  oidc.remember({access_token:'a',expires_in:300,refresh_token:jwt({iat:issued,nbf:issued+150,note:'\u00ff\u00fe?>'})});
  assert.equal(await oidc.refresh(),null);
  context.mock.timers.tick(149_000);
  assert.equal(await oidc.refresh(),null);assert.equal(sent,0);
  context.mock.timers.tick(1_000);
  assert.equal((await oidc.refresh()).access_token,'renewed');assert.equal(sent,1);
  oidc.forget();assert.equal(entries.size,0);
  for(const token of ['opaque',jwt({iat:issued})]){oidc.remember({access_token:'a',expires_in:300,refresh_token:token});await oidc.refresh()}
  assert.equal(sent,3);
 } finally {globalThis.fetch=savedFetch;globalThis.sessionStorage=savedStorage;await server.close()}
});
