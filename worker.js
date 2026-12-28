import {gift,panel} from './templates.js';
const reply=(body,status=200,headers={})=>new Response(body,{status,headers:{'Cache-Control':'no-store','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff',...headers}});
const html=body=>reply(body,200,{'Content-Type':'text/html; charset=utf-8'});
const cookie=(token,age)=>({'Set-Cookie':'__Host-avora='+token+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+age});
export default {async fetch(req,env){
 const u=new URL(req.url),p=u.pathname;
 if(p==='/admin'||p==='/admin/')return html(panel);
 if(/^\/regalo\/[\da-f-]{36}$/.test(p)){
 const data=await env.CARDS.get(p);
 return data?html(gift.replace('PERSONALIZED',data)):reply('No encontramos la tarjeta. Consultá con AVORA.',404)}
 if(!p.startsWith('/api/'))return env.ASSETS.fetch(req);
 if(req.method!=='POST'||req.headers.get('Origin')!==u.origin||req.headers.get('Content-Type')!=='application/json')return reply('Solicitud inválida',403);
 if(!env.CARDS)return reply('El almacenamiento de tarjetas no está disponible.',503);
 let data;try{data=await req.json()}catch{return reply('Datos inválidos',400)}
 if(p==='/api/login'){
 const key='fail:'+req.headers.get('CF-Connecting-IP');
 const fails=Number(await env.CARDS.get(key));
 if(fails>=6)return reply('Esperá unos minutos antes de volver a ingresar.',429);
 const enc=new TextEncoder();
 const valid=typeof data?.user==='string'&&typeof data?.pass==='string'&&data.user.length<=64&&data.pass.length<=256;
 async function verify(){
   if(env.ADMIN_PASSWORD){
     const digest=v=>crypto.subtle.digest('SHA-256',enc.encode(v));
     return data.user===(env.ADMIN_USER||'1234')&&crypto.subtle.timingSafeEqual(await digest(data.pass),await digest(env.ADMIN_PASSWORD))
   }
   const material=await crypto.subtle.importKey('raw',enc.encode(data.user+':'+data.pass),'PBKDF2',false,['deriveBits']);
   const actual=await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',iterations:100000,salt:enc.encode('a35410b4488ad8dc6cb0c7f8efea6f1f')},material,256);
   const expected=Uint8Array.from('0c02117840f0f3e4cfe2ee7a22806ffeee1c7677c8df7018fbdd64c346728c1f'.match(/../g),v=>parseInt(v,16));
   return crypto.subtle.timingSafeEqual(actual,expected);
 }
 if(!valid||!await verify()){
 await env.CARDS.put(key,String(fails+1),{expirationTtl:300});return reply('Usuario o contraseña incorrectos.',401)}
 const id=crypto.randomUUID();await env.CARDS.put('session:'+id,'1',{expirationTtl:3600});
 return reply('ok',200,cookie(id,3600))}
 const id=req.headers.get('Cookie')?.match(/(?:^|; )__Host-avora=([a-f0-9-]{36})(?:;|$)/)?.[1];
 if(p==='/api/logout'){if(id)await env.CARDS.delete('session:'+id);return reply('ok',200,cookie('',0))}
 if(!id||!await env.CARDS.get('session:'+id))return reply('Ingresá nuevamente al panel.',401);
 if(p!=='/api/create')return reply('Ruta inválida',404);
 const params=new URLSearchParams();
 const destination=data?.destino??'paseo';
 if(!['paseo','isla','punta'].includes(destination))return reply('Elegí un destino válido.',400);
 params.set('destino',destination);
 for(const [k,n] of Object.entries({para:32,de:50,mensaje:240})){
 if(typeof data?.[k]!=='string'||!data[k].trim()||data[k].length>n)return reply('Revisá los campos.',400);
 params.set(k,data[k].trim())}
 const path='/regalo/'+crypto.randomUUID();await env.CARDS.put(path,params.toString());return reply(path)
}};
