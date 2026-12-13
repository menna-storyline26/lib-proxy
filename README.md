# lib-proxy

Cloudflare Worker that answers free-chat questions for the Maktabti app, so the page never carries a provider key.

- `POST /chat` with `Authorization: Bearer <Google ID token>` and `{"question": "..."}`.
- Verifies the Google ID token (issuer, audience, `email_verified`, allowed email), enforces a request-size cap, a per-IP rate limit and a per-user hourly/daily limit.
- Tries the configured free providers in order and never logs prompts or credentials.

Secrets (Dashboard -> Worker -> Settings -> Variables and Secrets):

- `GROQ_SECRET` (secret, required)
- `OPENROUTER_SECRET` (secret, optional)
- `GOOGLE_CLIENT_ID` (secret, the web OAuth client id)
- `ALLOWED_EMAIL` (secret, the only account allowed to use it)

`APP_ORIGIN` is a plain variable in `wrangler.toml` (`https://menna-storyline26.github.io`).
