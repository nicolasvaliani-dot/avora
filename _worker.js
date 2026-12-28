// Pages keeps the browser on AVORA's public hostname. Only the gift-card
// endpoints use the existing Worker, so previously issued cards stay valid.
const service = 'https://avora.nicolas-valiani.workers.dev';
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const api = /^\/api\/(login|logout|create)$/.test(path);
    const page = /^\/admin\/?$/.test(path) || /^\/regalo\/[a-f0-9-]{36}$/.test(path);
    if (/^\/(worker\.js|templates\.js|_worker\.js|wrangler\.jsonc|\.assetsignore)$/.test(path)) return new Response(null,{status:404});
    if (!api && !page) return env.ASSETS.fetch(request);
    const headers = new Headers();
    if (api) {
      if (request.method !== 'POST' || request.headers.get('Origin') !== url.origin ||
          request.headers.get('Content-Type') !== 'application/json') return new Response(null,{status:403});
      headers.set('Origin',service);
      headers.set('Content-Type','application/json');
      const session = request.headers.get('Cookie')?.match(/(?:^|; )(__Host-avora=[a-f0-9-]{36})(?:;|$)/);
      if (session) headers.set('Cookie',session[1]);
    } else if (!['GET','HEAD'].includes(request.method)) return new Response(null,{status:405});
    const upstream = await fetch(service + path, {
      method: request.method, headers, body: api ? request.body : undefined, redirect:'manual'
    });
    if (upstream.status >= 300 && upstream.status < 400) return new Response('Servicio no disponible',{status:502});
    const responseHeaders = new Headers({'Cache-Control':'no-store','X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'});
    responseHeaders.set('Content-Type',upstream.headers.get('Content-Type') || 'text/plain; charset=utf-8');
    const cookie = upstream.headers.get('Set-Cookie');
    if (api && cookie?.startsWith('__Host-avora=')) responseHeaders.set('Set-Cookie',cookie);
    return new Response(upstream.body,{status:upstream.status,headers:responseHeaders});
  }
};
