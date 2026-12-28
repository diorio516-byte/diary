/* 우리 다이어리: 암호를 푼 화면·사진을 폰 안에서만 만들어 보여 주는 서비스 워커 (v2) */
'use strict';
const SHELL='hj-shell-v1', ENC='hj-enc-v1';
const SHELL_FILES=['./','index.html','manifest.webmanifest','k.json','icons/icon-192.png','icons/icon-512.png','icons/apple-touch-icon.png'];
const BASE=new URL('./',self.location).pathname;           // 예: /diary/
const PROT=/^(app|season1|movies|tarot|lover)\.html$|^(data|cfg|news|fresh)\.json$|^p\/[^/]+\.webp$/;   // v2: cfg.json(바로 공유 설정), news.json(아침 소식)
const TYPES={html:'text/html; charset=utf-8',json:'application/json; charset=utf-8',webp:'image/webp'};

self.addEventListener('install',e=>{self.skipWaiting();e.waitUntil(caches.open(SHELL).then(c=>c.addAll(SHELL_FILES)).catch(()=>{}));});
self.addEventListener('activate',e=>{e.waitUntil((async()=>{for(const k of await caches.keys())if(k!==SHELL&&k!==ENC)await caches.delete(k);await self.clients.claim();})());});

let KEY=null;
function readKey(){return new Promise(res=>{let r;try{r=indexedDB.open('hj-diary',1);}catch(e){res(null);return;}
 r.onupgradeneeded=()=>r.result.createObjectStore('k');
 r.onsuccess=()=>{const db=r.result;try{const g=db.transaction('k').objectStore('k').get('aes');g.onsuccess=()=>{db.close();res(g.result||null);};g.onerror=()=>{db.close();res(null);};}catch(e){db.close();res(null);}};
 r.onerror=()=>res(null);});}
async function key(){if(!KEY)KEY=await readKey();return KEY;}

async function encBytes(url,fresh){
 const c=await caches.open(ENC);
 if(!fresh){const hit=await c.match(url);if(hit)return hit.arrayBuffer();}
 for(let n=0;n<(/\/app\.html\.enc$/.test(url)?2:1);n++)try{const r=await fetch(n?url+'?r='+Date.now():url,{cache:n?'no-store':'no-cache'});if(r.ok){const cp=new Headers(r.headers);const buf=await r.arrayBuffer();   // 다 받은 새것은 저장이 안 돼도(폰 공간 부족 등) 그대로 보여 준다
   try{await c.put(url,new Response(buf.slice(0),{headers:cp}));}catch(e){try{await c.delete(url);await c.put(url,new Response(buf.slice(0),{headers:cp}));}catch(e2){}}return buf;}if(r.status===404){return null;}}catch(e){}
 if(url===APP&&MEM)return MEM.slice(0);const hit=await c.match(url);if(!hit)return null;const old=await hit.arrayBuffer();if(fresh)old.stale=true;return old;}
async function open(buf,k){return crypto.subtle.decrypt({name:'AES-GCM',iv:new Uint8Array(buf.slice(0,12))},k,buf.slice(12));}

/* 새 화면을 못 받아 옛 사본으로 열렸으면: 뒤에서 조용히 다시 받아 두고, 연 지 20초 안이면 바로 새 화면으로 바꾼다(그 뒤면 다음에 열 때). 누를 것 없음 */
const APP=self.location.origin+BASE+'app.html.enc';
let MEM=null,HEALAT=0,CHECKED=false,BUSY=null;   // MEM: 저장이 안 되는 폰에서도 방금 받은 새 화면을 쓰기 위한 메모리 사본
const tagOf=r=>(r&&r.headers.get('etag')||'').replace(/^W\//,'').replace(/-gzip"$/,'"');
function getApp(){if(!BUSY)BUSY=(async()=>{for(let n=0;n<3;n++){try{const r=await fetch(APP+'?r='+Date.now(),{cache:'no-store'});if(r.ok){const h=new Headers(r.headers);const buf=await r.arrayBuffer();MEM=buf;
   try{const c=await caches.open(ENC);await c.put(APP,new Response(buf.slice(0),{headers:h}));}catch(e){}return true;}}catch(e){}await new Promise(r=>setTimeout(r,1500*(n+1)));}return false;})().finally(()=>{BUSY=null;});return BUSY;}
async function heal(id){const t=Date.now();if(t-HEALAT<600000)return;HEALAT=t;if(!(await getApp())||Date.now()-t>20000)return;try{const c=await self.clients.get(id);if(c)await c.navigate(c.url);}catch(e){}}
async function quietCheck(){try{const c=await caches.open(ENC);const hit=await c.match(APP);if(!hit)return;await new Promise(r=>setTimeout(r,4000));const h=await fetch(APP,{method:'HEAD',cache:'no-store'});const now=await c.match(APP);if(h.ok&&tagOf(h)&&tagOf(h)!==tagOf(now))await getApp();}catch(e){}}
async function protectedResponse(rel){
 const k=await key();if(!k)return new Response('locked',{status:401});
 const fresh=!/^p\//.test(rel);                       // 사진은 한 번 받으면 그대로, 기록·화면은 새것 먼저
 const buf=await encBytes(self.location.origin+BASE+rel+'.enc',fresh);
 if(!buf)return new Response('missing',{status:404});
 try{const pt=await open(buf,k);const ext=rel.split('.').pop();const res=new Response(pt,{headers:{'Content-Type':TYPES[ext]||'application/octet-stream','Cache-Control':'no-store'}});res.stale=!!buf.stale;return res;}
 catch(e){KEY=null;return new Response('locked',{status:403});}}

async function appOrLock(req){
 const k=await key();
 if(k){const r=await protectedResponse('app.html');if(r.ok)return r;}
 try{const net=await fetch(BASE+'index.html',{cache:'no-cache'});if(net.ok){const c=await caches.open(SHELL);c.put(BASE+'index.html',net.clone());}return net;}
 catch(e){const hit=await caches.match(BASE+'index.html');return hit||new Response('인터넷 연결을 확인해 주세요.',{status:503,headers:{'Content-Type':'text/plain; charset=utf-8'}});}}

self.addEventListener('fetch',e=>{
 const req=e.request;if(req.method!=='GET')return;
 const u=new URL(req.url);if(u.origin!==self.location.origin||!u.pathname.startsWith(BASE))return;
 const rel=u.pathname.slice(BASE.length);
 if(req.mode==='navigate'&&(rel===''||rel==='index.html')){const p=appOrLock(req);e.respondWith(p);e.waitUntil(p.then(r=>r&&r.stale?heal(e.resultingClientId):null).catch(()=>{}));CHECKED=true;return;}
 if(!CHECKED){CHECKED=true;e.waitUntil(quietCheck());}
 if(PROT.test(rel)){e.respondWith(protectedResponse(rel));return;}
 if(/\.enc$/.test(rel))return;                         // 암호 파일은 그대로
 e.respondWith((async()=>{try{const net=await fetch(req);if(net.ok&&SHELL_FILES.includes(rel||'./')){const c=await caches.open(SHELL);c.put(req,net.clone());}return net;}
  catch(err){const hit=await caches.match(req);return hit||Response.error();}})());
});
self.addEventListener('message',e=>{if(e.data==='rekey')KEY=null;});
