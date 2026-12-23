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
