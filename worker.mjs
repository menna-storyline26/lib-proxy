import { createRemoteJWKSet, jwtVerify } from 'jose';

const googleKeys = createRemoteJWKSet(new URL('https://www.googleapis.com/oauth2/v3/certs'));
const system = 'أنت رفيق المعرفة، بتتكلم بالمصري. جاوب عن الأدب والكتب فقط. متخمنش مؤلف أو حبكة أو اقتباس لو مش متأكد. قول إنك مش عارف بدل التأليف. بلاش حرق للأحداث من غير ما يتطلب. متطلبش بيانات شخصية. جاوب باختصار.';
const targets = [
    ['GROQ_SECRET', 'https://api.groq.com/openai/v1/chat/completions', 'qwen/qwen3.8-27b'],
    ['OPENROUTER_SECRET', 'https://openrouter.ai/api/v1/chat/completions', 'nvidia/nemotron-3-ultra-550b-a55b:free'],
];

export default {
    async fetch(request, env) {
        const origin = request.headers.get('Origin');
        const url = new URL(request.url);
        const headers = { 'Content-Type': 'application/json; charset=utf-8', 'Vary': 'Origin', 'Cache-Control': 'no-store' };
        const reply = (status, body) => new Response(JSON.stringify(body), { status, headers });
        if (url.pathname !== '/chat') return reply(404, { error: 'not_found' });
        if (!env.APP_ORIGIN || origin !== env.APP_ORIGIN) return reply(403, { error: 'origin' });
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
            const { payload } = await jwtVerify(token, googleKeys, {
                issuer: ['https://accounts.google.com', 'accounts.google.com'], audience: env.GOOGLE_CLIENT_ID,
                algorithms: ['RS256'], requiredClaims: ['exp', 'iat', 'sub'],
            });
            if (payload.email_verified !== true || typeof payload.email !== 'string'
                || payload.email.toLowerCase() !== env.ALLOWED_EMAIL.toLowerCase()) return reply(403, { error: 'not_allowed' });
            user = payload.sub;
        } catch { return reply(401, { error: 'sign_in' }); }
        if (!request.headers.get('Content-Type')?.toLowerCase().startsWith('application/json')) return reply(415, { error: 'json' });
        let question;
        try {
            const reader = request.body.getReader();
            const parts = [];
            let size = 0;
            while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                size += value.byteLength;
                if (size > 6144) { await reader.cancel(); return reply(413, { error: 'too_long' }); }
                parts.push(value);
            }
            const bytes = new Uint8Array(size);
            let offset = 0;
            for (const p of parts) { bytes.set(p, offset); offset += p.byteLength; }
            question = JSON.parse(new TextDecoder().decode(bytes)).question;
            if (typeof question !== 'string' || !question.trim() || question.length > 1000) throw Error();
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
                        { role: 'system', content: system }, { role: 'user', content: question.trim() },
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
