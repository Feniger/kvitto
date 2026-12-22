// Kattens kvittoredovisning – Cloudflare Worker
// Serverar appen (index.html) och en delad kvittoavläsning på /api/ocr.
// OpenAI-nyckeln finns bara här som hemlighet (OPENAI_API_KEY) och når aldrig webbläsaren.
//
// Inställningar (Cloudflare → Worker → Settings → Variables and Secrets):
//   OPENAI_API_KEY      (Secret)  OpenAI-nyckel, sk-...
//   ACCESS_TEAM_DOMAIN  (Text)    t.ex. dittnamn.cloudflareaccess.com
//   ACCESS_AUD          (Text)    "Application Audience (AUD) Tag" från Cloudflare Access
//
// Säkerhet: /api/ocr fungerar bara för användare som loggat in via Cloudflare Access.
// Saknas ACCESS_TEAM_DOMAIN/ACCESS_AUD är avläsningen avstängd (stänger hellre än öppnar).

const ALLOWED_MODELS = new Set(['gpt-4o-mini', 'gpt-4o']);
const MAX_BODY_BYTES = 12 * 1024 * 1024; // ~ en 2000px JPEG i base64 med marginal
const MAX_TOKENS_CAP = 800;

let jwksCache = { url: '', keys: null, fetchedAt: 0 };

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}

function b64urlToBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlToJson(s) {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(s)));
}

function getAccessToken(request) {
  const h = request.headers.get('Cf-Access-Jwt-Assertion');
  if (h) return h;
  const cookie = request.headers.get('Cookie') || '';
  const m = cookie.match(/(?:^|;\s*)CF_Authorization=([^;]+)/);
  return m ? m[1] : '';
}

async function getJwks(env) {
  const url = env.ACCESS_CERTS_URL || `https://${env.ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs`;
  const fresh = jwksCache.url === url && jwksCache.keys && Date.now() - jwksCache.fetchedAt < 60 * 60 * 1000;
  if (fresh) return jwksCache.keys;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`certs HTTP ${res.status}`);
  const body = await res.json();
  jwksCache = { url, keys: body.keys || [], fetchedAt: Date.now() };
  return jwksCache.keys;
}

// Verifierar Cloudflare Access-token (RS256). Returnerar e-post vid giltig inloggning, annars ''.
async function verifyAccess(request, env) {
  if (!env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD) return '';
  const token = getAccessToken(request);
  const parts = token.split('.');
  if (parts.length !== 3) return '';
  let header, payload;
  try {
    header = b64urlToJson(parts[0]);
    payload = b64urlToJson(parts[1]);
  } catch (e) {
    return '';
  }
  if (header.alg !== 'RS256') return '';

  const now = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp < now) return '';
  if (payload.nbf && payload.nbf > now + 60) return '';
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(env.ACCESS_AUD)) return '';
  const expectedIss = env.ACCESS_CERTS_URL ? payload.iss : `https://${env.ACCESS_TEAM_DOMAIN}`;
  if (payload.iss !== expectedIss) return '';

  let keys;
  try { keys = await getJwks(env); } catch (e) { return ''; }
  const jwk = keys.find(k => k.kid === header.kid);
  if (!jwk) return '';
  const key = await crypto.subtle.importKey(
    'jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']
  );
  const ok = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5', key, b64urlToBytes(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );
  return ok ? String(payload.email || payload.common_name || 'inloggad') : '';
}

// Tillåt bara kvittoavläsning: kända modeller, inbäddade bilder (data:), begränsad svarslängd.
function sanitizeOcrBody(body) {
  if (!body || typeof body !== 'object') throw new Error('Ogiltig förfrågan.');
  if (!ALLOWED_MODELS.has(body.model)) throw new Error('Modellen är inte tillåten.');
  if (!Array.isArray(body.messages) || body.messages.length === 0 || body.messages.length > 4) {
    throw new Error('Ogiltiga meddelanden.');
  }
  for (const m of body.messages) {
    if (!m || !['system', 'user'].includes(m.role)) throw new Error('Ogiltig roll.');
    if (Array.isArray(m.content)) {
      for (const part of m.content) {
        if (part.type === 'image_url' && !String(part.image_url?.url || '').startsWith('data:image/')) {
          throw new Error('Endast uppladdade bilder tillåts.');
        }
        if (!['text', 'image_url'].includes(part.type)) throw new Error('Ogiltigt innehåll.');
      }
    } else if (typeof m.content !== 'string') {
      throw new Error('Ogiltigt innehåll.');
    }
  }
  return {
    model: body.model,
    temperature: typeof body.temperature === 'number' ? body.temperature : 0,
    max_tokens: Math.min(Number(body.max_tokens) || 600, MAX_TOKENS_CAP),
    response_format: body.response_format,
    messages: body.messages,
    n: 1
  };
}

async function handleOcr(request, env) {
  if (request.method !== 'POST') return json({ error: 'Använd POST.' }, 405);
  if (!env.OPENAI_API_KEY) return json({ error: 'Delad avläsning saknar nyckel (OPENAI_API_KEY).' }, 503);
  if (!env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD) {
    return json({ error: 'Inloggning är inte konfigurerad – delad avläsning avstängd.' }, 503);
  }
  const user = await verifyAccess(request, env);
  if (!user) return json({ error: 'Inte inloggad. Ladda om sidan och logga in igen.' }, 401);

  const len = Number(request.headers.get('Content-Length') || 0);
  if (len > MAX_BODY_BYTES) return json({ error: 'Bilden är för stor.' }, 413);
  const raw = await request.text();
  if (raw.length > MAX_BODY_BYTES) return json({ error: 'Bilden är för stor.' }, 413);

  let clean;
  try {
    clean = sanitizeOcrBody(JSON.parse(raw));
  } catch (e) {
    return json({ error: e.message || 'Ogiltig förfrågan.' }, 400);
  }

  const base = env.OPENAI_BASE_URL || 'https://api.openai.com';
  const upstream = await fetch(`${base}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${env.OPENAI_API_KEY}` },
    body: JSON.stringify(clean)
  });
  const text = await upstream.text();
  console.log(JSON.stringify({ event: 'ocr', user, model: clean.model, status: upstream.status }));
  if (!upstream.ok) {
    let msg = `OpenAI svarade ${upstream.status}`;
    if (upstream.status === 429) msg = 'OpenAI: kvot eller saldo slut (429).';
    if (upstream.status === 401) msg = 'OpenAI-nyckeln på servern är ogiltig (401).';
    return json({ error: msg }, 502);
  }
  return new Response(text, { status: 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/api/status') {
      const user = await verifyAccess(request, env);
      return json({ ocr: !!(user && env.OPENAI_API_KEY), user });
    }
    if (url.pathname === '/api/ocr') return handleOcr(request, env);
    if (url.pathname.startsWith('/api/')) return json({ error: 'Okänd adress.' }, 404);
    return env.ASSETS.fetch(request);
  }
};
