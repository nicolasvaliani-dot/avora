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
 if(!env.ADMIN_PASSWORD||env.ADMIN_PASSWORD.length<16)return reply('Falta configurar la clave de administración.',503);
 let data;try{data=await req.json()}catch{return reply('Datos inválidos',400)}
 if(p==='/api/login'){
 const key='fail:'+req.headers.get('CF-Connecting-IP');
 const fails=Number(await env.CARDS.get(key));
 if(fails>=6)return reply('Esperá unos minutos antes de volver a ingresar.',429);
 const digest=s=>crypto.subtle.digest('SHA-256',new TextEncoder().encode(String(s)));
 if(data?.user!=='1234'||!crypto.subtle.timingSafeEqual(await digest(data?.pass),await digest(env.ADMIN_PASSWORD))){
 await env.CARDS.put(key,String(fails+1),{expirationTtl:300});return reply('Usuario o contraseña incorrectos.',401)}
 const id=crypto.randomUUID();await env.CARDS.put('session:'+id,'1',{expirationTtl:3600});
 return reply('ok',200,cookie(id,3600))}
 const id=req.headers.get('Cookie')?.match(/(?:^|; )__Host-avora=([a-f0-9-]{36})(?:;|$)/)?.[1];
 if(p==='/api/logout'){if(id)await env.CARDS.delete('session:'+id);return reply('ok',200,cookie('',0))}
 if(!id||!await env.CARDS.get('session:'+id))return reply('Ingresá nuevamente al panel.',401);
 if(p!=='/api/create')return reply('Ruta inválida',404);
 const params=new URLSearchParams();
 for(const [k,n] of Object.entries({para:32,de:50,mensaje:240})){
 if(typeof data?.[k]!=='string'||!data[k].trim()||data[k].length>n)return reply('Revisá los campos.',400);
 params.set(k,data[k].trim())}
 const path='/regalo/'+crypto.randomUUID();await env.CARDS.put(path,params.toString());return reply(path)
}};
