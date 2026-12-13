
function bookContext(book) {
    const bits = ['الكتاب اللي المستخدمة بتسأل عنه: ' + (book.title || 'بدون عنوان')];
    if (book.author) bits.push('المؤلف: ' + book.author);
    if (book.notes) bits.push('ملاحظاتها عن الكتاب: ' + book.notes);
    bits.push('خلي إجاباتك عن الكتاب ده، وافتكر إن المحادثة اللي فاتت كانت عنه.');
    return bits.join('\n');
}

const AUDIENCES = [
    '507265551325-jt3ojp7s5hidlpgmnsgrqbu00tmoo80l.apps.googleusercontent.com',
    '507265551325-vc4ib12qjd61ujgsr9uqav3fjc5dp84s.apps.googleusercontent.com',
];
const OAUTH_CLIENT = '507265551325-jt3ojp7s5hidlpgmnsgrqbu00tmoo80l.apps.googleusercontent.com';
const COOKIE_SESS = 'mkt_sess';
const COOKIE_STATE = 'mkt_state';
const SCOPES = 'openid email profile https://www.googleapis.com/auth/drive.appdata';
const YEAR = 31536000;

const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (str) => Uint8Array.from(atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4)), (c) => c.charCodeAt(0));

async function cookieKey(env) {
    const raw = Uint8Array.from(atob(env.COOKIE_KEY || ''), (c) => c.charCodeAt(0));
    return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function seal(env, obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await cookieKey(env), new TextEncoder().encode(JSON.stringify(obj)));
    return b64u(iv) + '.' + b64u(ct);
}

async function unseal(env, value) {
    const [ivPart, ctPart] = String(value || '').split('.');
    if (!ivPart || !ctPart) return null;
    try {
        const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(ivPart) }, await cookieKey(env), unb64u(ctPart));
        return JSON.parse(new TextDecoder().decode(pt));
    } catch { return null; }
}

const readCookie = (request, name) => {
    const raw = request.headers.get('Cookie') || '';
    for (const part of raw.split(';')) {
        const [k, ...rest] = part.trim().split('=');
        if (k === name) return rest.join('=');
    }
    return '';
};

const sessCookie = (value, maxAge) => `${COOKIE_SESS}=${value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;

function redirect(location, extraCookies = []) {
    const headers = new Headers({ Location: location, 'Cache-Control': 'no-store' });
    extraCookies.forEach((c) => headers.append('Set-Cookie', c));
    return new Response(null, { status: 302, headers });
}

async function tokenEndpoint(env, params) {
    const body = new URLSearchParams({ client_id: OAUTH_CLIENT, client_secret: env.GOOGLE_CLIENT_SECRET, ...params });
    const res = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body,
    });
    const data = await res.json().catch(() => null);
    return { ok: res.ok, data };
}

async function authRoute(request, env, url) {
    const base = url.origin;
    if (!env.GOOGLE_CLIENT_SECRET || !env.COOKIE_KEY || !env.ALLOWED_EMAIL) {
        return new Response('setup', { status: 503 });
    }

    if (url.pathname === '/auth/login') {
        const state = b64u(crypto.getRandomValues(new Uint8Array(16)));
        const auth = new URL('https://accounts.google.com/o/oauth2/v2/auth');
        auth.searchParams.set('client_id', OAUTH_CLIENT);
        auth.searchParams.set('redirect_uri', `${base}/auth/callback`);
        auth.searchParams.set('response_type', 'code');
        auth.searchParams.set('scope', SCOPES);
        auth.searchParams.set('access_type', 'offline');
        auth.searchParams.set('prompt', 'consent');
        auth.searchParams.set('include_granted_scopes', 'true');
        auth.searchParams.set('state', state);
        if (env.ALLOWED_EMAIL) auth.searchParams.set('login_hint', env.ALLOWED_EMAIL);
        return redirect(auth.toString(), [`${COOKIE_STATE}=${state}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`]);
    }

    if (url.pathname === '/auth/callback') {
        const state = url.searchParams.get('state') || '';
        if (!state || state !== readCookie(request, COOKIE_STATE)) return redirect('/?auth=state');
        const code = url.searchParams.get('code') || '';
        if (!code) return redirect('/?auth=cancelled');
        const { ok, data } = await tokenEndpoint(env, {
            grant_type: 'authorization_code',
            code,
            redirect_uri: `${base}/auth/callback`,
        });
        if (!ok || !data || !data.refresh_token) return redirect('/?auth=exchange');
        let email = '';
        try {
            const payload = JSON.parse(atob(String(data.id_token || '').split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
            email = String(payload.email || '').toLowerCase();
        } catch { /* ignore */ }
        if (!email) {
            try {
                const info = await fetch('https://oauth2.googleapis.com/tokeninfo?access_token=' + encodeURIComponent(data.access_token))
                    .then((r) => (r.ok ? r.json() : null));
                email = String((info && info.email) || '').toLowerCase();
            } catch { /* ignore */ }
        }
        if (email !== String(env.ALLOWED_EMAIL).toLowerCase()) return redirect(`${env.APP_ORIGIN}/maktabti-chat/?auth=denied`);
        // بنسلّم الـrefresh token للتطبيق في الـhash (مش بيتبعت للسيرفر) والتطبيق بيحفظه على الجهاز.
        const target = `${env.APP_ORIGIN}/maktabti-chat/#rt=${encodeURIComponent(data.refresh_token)}`;
        return redirect(target, [`${COOKIE_STATE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`]);
    }

    if (url.pathname === '/auth/exchange' || url.pathname === '/auth/refresh') {
        const cors = {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
            'Access-Control-Allow-Origin': 'https://menna-storyline26.github.io',
            'Access-Control-Allow-Headers': 'Content-Type',
            'Access-Control-Allow-Methods': 'POST, OPTIONS',
        };
        if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
        if (request.method !== 'POST') return new Response(JSON.stringify({ error: 'method' }), { status: 405, headers: cors });
        let body = {};
        try { body = await request.json(); } catch { body = {}; }
        if (url.pathname === '/auth/exchange') {
            if (!body.code || !body.redirect_uri) return new Response(JSON.stringify({ error: 'input' }), { status: 400, headers: cors });
            const { ok, data } = await tokenEndpoint(env, {
                grant_type: 'authorization_code',
                code: String(body.code),
                redirect_uri: String(body.redirect_uri),
            });
            if (!ok || !data || !data.refresh_token) return new Response(JSON.stringify({ error: 'exchange' }), { status: 400, headers: cors });
            return new Response(JSON.stringify({
                refresh_token: data.refresh_token,
                access_token: data.access_token,
                expires_in: Number(data.expires_in) || 3599,
            }), { headers: cors });
        }
        if (!body.refresh_token) return new Response(JSON.stringify({ error: 'input' }), { status: 400, headers: cors });
        const { ok, data } = await tokenEndpoint(env, { grant_type: 'refresh_token', refresh_token: String(body.refresh_token) });
        if (!ok || !data || !data.access_token) return new Response(JSON.stringify({ error: 'expired' }), { status: 401, headers: cors });
        return new Response(JSON.stringify({
            access_token: data.access_token,
            expires_in: Number(data.expires_in) || 3599,
            refresh_token: data.refresh_token || undefined,
        }), { headers: cors });
    }

    if (url.pathname === '/auth/token') {
        const sealed = readCookie(request, COOKIE_SESS);
        if (!sealed) return new Response(JSON.stringify({ error: 'none' }), { status: 401, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
        const box = await unseal(env, sealed);
        if (!box || !box.rt) return new Response(JSON.stringify({ error: 'none' }), { status: 401, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
        const { ok, data } = await tokenEndpoint(env, { grant_type: 'refresh_token', refresh_token: box.rt });
        if (!ok || !data || !data.access_token) {
            return new Response(JSON.stringify({ error: 'expired' }), { status: 401, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
        }
        const headers = new Headers({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        if (data.refresh_token) headers.append('Set-Cookie', sessCookie(await seal(env, { rt: data.refresh_token, email: box.email }), YEAR));
        return new Response(JSON.stringify({ access_token: data.access_token, expires_in: Number(data.expires_in) || 3599 }), { headers });
    }

    if (url.pathname === '/auth/migrate') {
        const sealed = readCookie(request, COOKIE_SESS);
        const box = await unseal(env, sealed);
        if (!box || !box.rt) return redirect('/?auth=none');
        const oldToken = url.searchParams.get('t') || '';
        if (!oldToken) return redirect('/?auth=notoken');
        const { ok, data } = await tokenEndpoint(env, { grant_type: 'refresh_token', refresh_token: box.rt });
        if (!ok || !data || !data.access_token) return redirect('/?auth=refresh');
        const newToken = data.access_token;
        const listUrl = 'https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&fields=files(id,name)&pageSize=1000';
        const oldList = await fetch(listUrl, { headers: { Authorization: 'Bearer ' + oldToken } }).then((r) => (r.ok ? r.json() : { files: [] })).catch(() => ({ files: [] }));
        const newList = await fetch(listUrl, { headers: { Authorization: 'Bearer ' + newToken } }).then((r) => (r.ok ? r.json() : { files: [] })).catch(() => ({ files: [] }));
        const have = new Set((newList.files || []).map((f) => f.name));
        let copied = 0;
        for (const file of (oldList.files || [])) {
            if (have.has(file.name)) continue;
            const bin = await fetch('https://www.googleapis.com/drive/v3/files/' + file.id + '?alt=media', { headers: { Authorization: 'Bearer ' + oldToken } });
            if (!bin.ok) continue;
            const buf = await bin.arrayBuffer();
            const created = await fetch('https://www.googleapis.com/drive/v3/files', {
                method: 'POST',
                headers: { Authorization: 'Bearer ' + newToken, 'Content-Type': 'application/json' },
                body: JSON.stringify({ name: file.name, parents: ['appDataFolder'] }),
            });
            if (!created.ok) continue;
            const made = await created.json();
            const up = await fetch('https://www.googleapis.com/upload/drive/v3/files/' + made.id + '?uploadType=media', {
                method: 'PATCH',
                headers: { Authorization: 'Bearer ' + newToken, 'Content-Type': 'application/octet-stream' },
                body: buf,
            });
            if (up.ok) copied += 1;
        }
        return new Response(JSON.stringify({ old: (oldList.files || []).length, have: (newList.files || []).length, copied }), { headers: { 'Content-Type': 'application/json' } });
    }

    if (url.pathname === '/auth/logout') {
        return new Response(JSON.stringify({ ok: true }), {
            headers: { 'Content-Type': 'application/json', 'Set-Cookie': sessCookie('', 0), 'Cache-Control': 'no-store' },
        });
    }

    return new Response('not found', { status: 404 });
}

const system = 'أنت رفيق المعرفة، بتتكلم بالمصري. جاوب عن الأدب والكتب فقط. متخمنش مؤلف أو حبكة أو اقتباس لو مش متأكد. قول إنك مش عارف بدل التأليف. بلاش حرق للأحداث من غير ما يتطلب. متطلبش بيانات شخصية. جاوب باختصار.';
const targets = [
    ['GROQ_SECRET', 'https://api.groq.com/openai/v1/chat/completions', 'qwen/qwen3.8-27b'],
    ['OPENROUTER_SECRET', 'https://openrouter.ai/api/v1/chat/completions', 'nvidia/nemotron-3-ultra-550b-a55b:free'],
];

export default {
    async fetch(request, env) {
        const origin = request.headers.get('Origin');
        const url = new URL(request.url);
        if (url.pathname === '/') return new Response(null, { status: 302, headers: { Location: 'https://menna-storyline26.github.io/maktabti-chat/' } });
        if (url.pathname.startsWith('/auth/')) return authRoute(request, env, url);
        if (request.method === 'GET' && url.pathname === '/pdf.min.js') {
            return new Response(PDFJS, { headers: { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'public, max-age=86400' } });
        }
        if (request.method === 'GET' && url.pathname === '/pdf.min.js') {
            return new Response(PDFJS, { headers: { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'public, max-age=86400' } });
        }
        const headers = { 'Content-Type': 'application/json; charset=utf-8', 'Vary': 'Origin', 'Cache-Control': 'no-store' };
        const reply = (status, body) => new Response(JSON.stringify(body), { status, headers });
        if (url.pathname !== '/chat') return reply(404, { error: 'not_found' });
        if (!env.APP_ORIGIN || (origin !== env.APP_ORIGIN && origin !== url.origin)) return reply(403, { error: 'origin' });
        headers['Access-Control-Allow-Origin'] = origin;
        if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: {
            ...headers, 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Access-Control-Allow-Headers': 'Authorization, Content-Type',
        } });
        if (request.method !== 'POST') return reply(405, { error: 'method' });
        if (!env.GOOGLE_CLIENT_ID || !env.ALLOWED_EMAIL || !env.CHAT_LIMITS || !env.IP_LIMIT) return reply(503, { error: 'setup' });
        const token = request.headers.get('Authorization')?.match(/^Bearer ([\w.-]{20,4096})$/)?.[1];
        if (!token) return reply(401, { error: 'sign_in' });
        const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
        if (!(await env.IP_LIMIT.limit({ key: ip })).success) return reply(429, { error: 'limit' });
        let user;
        try {
            const info = await fetch(`https://oauth2.googleapis.com/tokeninfo?access_token=${encodeURIComponent(token)}`,
                { signal: AbortSignal.timeout(8000) }).then(res => (res.ok ? res.json() : null));
            if (!info || !(AUDIENCES.includes(info.aud) || info.aud === env.GOOGLE_CLIENT_ID) || Number(info.expires_in) <= 0) return reply(401, { error: 'sign_in' });
            if (String(info.email_verified) !== 'true' || typeof info.email !== 'string'
                || info.email.toLowerCase() !== env.ALLOWED_EMAIL.toLowerCase()) return reply(403, { error: 'not_allowed' });
            user = info.sub;
        } catch { return reply(401, { error: 'sign_in' }); }
        if (!request.headers.get('Content-Type')?.toLowerCase().startsWith('application/json')) return reply(415, { error: 'json' });
        let question;
        let history = [];
        let book = null;
        try {
            const reader = request.body.getReader();
            const parts = [];
            let size = 0;
            while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                size += value.byteLength;
                if (size > 32768) { await reader.cancel(); return reply(413, { error: 'too_long' }); }
                parts.push(value);
            }
            const bytes = new Uint8Array(size);
            let offset = 0;
            for (const p of parts) { bytes.set(p, offset); offset += p.byteLength; }
            const payload = JSON.parse(new TextDecoder().decode(bytes));
            question = payload.question;
            if (typeof question !== 'string' || !question.trim() || question.length > 1000) throw Error();
            if (Array.isArray(payload.history)) {
                history = payload.history
                    .filter((m) => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string' && m.content.trim())
                    .slice(-12)
                    .map((m) => ({ role: m.role, content: m.content.trim().slice(0, 2000) }));
            }
            if (payload.book && typeof payload.book === 'object') {
                const b = payload.book;
                book = {
                    title: String(b.title || '').slice(0, 200),
                    author: String(b.author || '').slice(0, 120),
                    notes: String(b.notes || '').slice(0, 600),
                };
            }
        } catch { return reply(400, { error: 'question' }); }
        const limits = env.CHAT_LIMITS.get(env.CHAT_LIMITS.idFromName(user));
        if (!(await limits.fetch('https://limits/allow', { method: 'POST' })).ok) return reply(429, { error: 'limit' });
        const reasons = [];
        for (const [secret, endpoint, model] of targets) {
            if (!env[secret]) { reasons.push(secret + ':missing'); continue; }
            try {
                const r = await fetch(endpoint, {
                    method: 'POST', signal: AbortSignal.timeout(20000),
                    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${env[secret]}` },
                    body: JSON.stringify({ model, ...(secret === 'OPENROUTER_SECRET' ? { provider: { data_collection: 'deny', zdr: true }, store: false } : {}), max_tokens: 700, temperature: 0.3, messages: [
                        { role: 'system', content: book ? system + '\n\n' + bookContext(book) : system },
                        ...history,
                        { role: 'user', content: question.trim() },
                    ] }),
                });
                if (!r.ok) { reasons.push(secret + ':' + r.status); continue; }
                const answer = (await r.json()).choices?.[0]?.message?.content;
                if (typeof answer === 'string' && answer.trim()) return reply(200, { answer: answer.trim().slice(0, 6000) });
            } catch (err) { reasons.push(secret + ':error:' + String(err && err.message || err).slice(0, 90)); }
        }
        return reply(503, { error: 'unavailable', reasons });
    },
};

export class ChatLimits {
    constructor(state) { this.sql = state.storage.sql; this.sql.exec('CREATE TABLE IF NOT EXISTS counts (id INTEGER PRIMARY KEY, hour INTEGER, h_count INTEGER, day INTEGER, d_count INTEGER)'); }
    fetch() {
        const now = Date.now();
        const hour = Math.floor(now / 3600000);
        const day = Math.floor(now / 86400000);
        const previous = this.sql.exec('SELECT * FROM counts WHERE id = 1').toArray()[0];
        const hours = previous?.hour === hour ? previous.h_count : 0;
        const days = previous?.day === day ? previous.d_count : 0;
        if (hours >= 60 || days >= 40) return new Response(null, { status: 429 });
        this.sql.exec('INSERT OR REPLACE INTO counts VALUES (1, ?, ?, ?, ?)', hour, hours + 1, day, days + 1);
        return new Response(null, { status: 204 });
    }
}
