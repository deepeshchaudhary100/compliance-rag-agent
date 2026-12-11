# Access control, approval flow and UI refresh

Status: draft for approval, 2026-12-11

## Intent

The live demo should be open to anyone for a first look, while the parts that spend model quota stay behind an approval the owner controls. Recruiters and interviewers should see something useful in under a minute without an account. People who want to try the live agent sign in with Google or GitHub, say who they are and why, and the owner approves or rejects them from an email or an admin page.

## Goals

- **Public, no login:** the GCP audit on the demo snapshot, a set of example questions with pre-generated cited answers, an "About" section, and the index/model status.
- **Live agent for approved users only:** sign in with Google or GitHub (OAuth). First sign-in shows a short request form. Requests notify the owner by email.
- **Owner decides two ways:** one-tap Approve/Reject buttons in the email, and an `/admin` page listing requests and users (approve, reject, revoke, adjust daily limit), with history.
- **Per-user daily quota** (default 10 questions/day) so one user cannot use up the free model quota. The owner (admin) has no limit.
- **The applicant gets an email** when approved or rejected.
- **UI refresh:** header with About, status badge (index ready / building with progress, model in use), friendly messages for quota and errors, "Answered by <model>" under each answer, works on mobile.

## Non-goals

- Passwords or local accounts. No password storage at all.
- Payments, plans, teams.
- Uploading custom snapshots for anonymous users (stays for approved users and admin).

## Anti-goals

- Anything that lets a stranger burn the free Gemini/Groq quota.
- Storing more personal data than needed (only provider ID, email, name, form answers).
- Approval links that work twice, work after 48 hours, or work if guessed.

## Constraints

- Runs on the current 1 GB Oracle VM (and later the A1 VM) inside the same container; no new services.
- Secrets only in `/opt/cra/.env`: `SESSION_SECRET`, `GOOGLE_CLIENT_ID/SECRET`, `GITHUB_CLIENT_ID/SECRET`, `SMTP_PASSWORD`.
- Email is plain SMTP, so the provider can change by editing `.env` only. Default: Resend (`smtp.resend.com:465`, user `resend`, password = API key) sending from `noreply@notify.vexibit.com`. Free tier: 100 emails/day.
- Owner mailbox for notifications: `OWNER_EMAIL` (Zoho `@vexibit.com` once set up; Gmail until then).
- Existing basic auth becomes the admin login (`BASIC_AUTH_USER/PASSWORD`).

## Approaches considered

1. **Authlib + Starlette sessions + SQLite (chosen).** Authlib handles Google (OpenID Connect) and GitHub OAuth in a few lines; a signed session cookie holds the user ID; SQLite in `data/` holds users, requests, usage and an audit log. No new service, easy to test with fakes.
2. **External auth (Auth0, Clerk, Supabase Auth).** Less code, but another account, another secret, another outage point and vendor lock-in for a tiny user base.
3. **Hosted DB (Vercel/Neon Postgres).** Useful when the app runs on many servers; here it only adds network latency and a secret. The storage layer is a small repository class, so moving to Postgres later is one adapter.

## Design

### Data (SQLite, `data/app.db`)
- `users(id, provider, provider_sub, email, name, avatar_url, status[new|pending|approved|rejected|revoked], daily_limit, created_at, decided_at)`
- `requests(id, user_id, company, role, purpose, created_at, status, decided_at, decided_via[email|admin])`
- `usage(user_id, day, count)` — reset implicitly by date.
- `audit_log(ts, actor, action, target, ip)` — sign-ins, requests, decisions, revocations.

### Flows
1. Visitor opens `/`: public demo (audit, examples, About, status). "Try the live agent" → Sign in with Google / GitHub.
2. OAuth callback creates or loads the user and sets a signed, `HttpOnly`, `Secure`, `SameSite=Lax` session cookie (7 days).
3. New user → request form (name prefilled, company, role, purpose 20–500 chars). Submit → status `pending`, owner email with Approve / Reject buttons and a link to `/admin`.
4. Buttons hit `/admin/decide?token=...`: an itsdangerous-signed token with request ID, action and 48-hour expiry; it shows a confirm page (so link scanners in mail clients cannot approve by prefetching) and acts only if the request is still `pending`.
5. `/admin` (basic auth): pending requests first, then users with status, usage today, limit; approve, reject, revoke, change limit. Every action is written to `audit_log`.
6. Approved user → live chat and snapshot upload, `daily_limit` questions/day; the UI shows "7 of 10 left today".
7. Applicant is emailed on approval or rejection.

### Endpoints
- Public: `GET /`, `GET /healthz` (adds `progress: {embedded, total}`, `chat_model`), `POST /api/audit` (demo snapshot only), `GET /api/examples`.
- Auth: `GET /auth/{google,github}/login`, `GET /auth/{provider}/callback`, `POST /auth/logout`, `GET /api/me`, `POST /api/access-request`.
- Approved users or admin: `POST /api/chat`, `POST /api/audit` with upload.
- Admin: `GET /admin`, `GET/POST /admin/decide`, `POST /admin/users/{id}`.

### Security
- State parameter and PKCE through Authlib; only verified emails accepted (Google `email_verified`, GitHub primary verified email).
- CSRF: state-changing endpoints accept JSON only and check `Origin` against `PUBLIC_URL`; cookies are `SameSite=Lax`.
- Rate limits stay per IP; per-user quota on top.
- Email content escapes user-supplied text; form fields length-limited.

### Examples
`scripts/build_examples.py` runs 5 example questions once against the real index and writes `data/examples.json` (answers, citations, model). The UI shows them instantly with "pre-generated on <date>".

### Index progress
Ingest writes `data/index/progress.json` (`embedded`, `total`, `updated_at`) after each batch; `/healthz` reports it, and the UI shows "Index building: 1,973 / 2,621".

### Legal pages and disclaimer
Static pages `/terms` and `/privacy`, linked in the footer and from the form. The form has a required checkbox: "I have read the Terms and Privacy Policy". The pages say, in plain English:
- This is a personal test project and research tool built by one person. It is not a company product and not a business service.
- Answers are AI-generated research aids, not legal, compliance or audit advice. Verify with the official standard text and a qualified professional.
- Service is provided as-is, with best-effort availability like a free tier: it may be slow, change or stop at any time, with no SLA.
- The service is free. No payments are taken, so there is nothing to refund.
- Privacy: what is stored (name, email, provider ID, company, role, purpose, usage counts); questions and uploaded snapshots go to the AI provider (Gemini or Groq) to produce answers; nothing is sold; email the contact address to have your data deleted.
- Contact: `support@vexibit.com`.
- Also in the Terms: no warranty of any kind; no liability for any loss from using the service, to the extent the law allows; the user indemnifies the owner for misuse; acceptable use (no confidential, client or personal data in questions or uploads; no illegal use; no scraping or reselling); 18+ only; the owner may suspend any account; terms may change, with the version and date shown; Indian law, courts at Ghaziabad (U.P.); a grievance contact that replies within 30 days.

### Consent on the sign-in page (clickwrap)
- The sign-in page shows a short summary (personal research tool, not advice, as-is, free) and an unticked checkbox "I am 18+ and agree to the Terms and Privacy Policy". The Google and GitHub buttons stay disabled until it is ticked.
- Each acceptance is stored in `consents(user_id, terms_version, accepted_at, ip, user_agent)`. When `TERMS_VERSION` changes, users must accept again on their next sign-in.
- The pages are versioned files in the repo, so every past version can be shown later.

## Left to the builder
- Exact visual styling, within the existing CSS approach (no framework).
- Wording of emails and UI text, in plain English.
- Test structure, following the existing fakes (fake OAuth provider, fake SMTP).

## Setup the owner does once
- Google OAuth client (new project `compliance-rag-agent`, redirect `https://rag.vexibit.com/auth/google/callback`) and GitHub OAuth app (callback `https://rag.vexibit.com/auth/github/callback`); secrets into `.env`.
- Resend API key into `.env` as `SMTP_PASSWORD`; DNS records for `notify.vexibit.com` in BigRock.
- `OWNER_EMAIL`, `SESSION_SECRET` (`openssl rand -hex 32`), `PUBLIC_URL=https://rag.vexibit.com`.

## Out of scope (decided 2026-12-11)
Paid plans and UPI payments were considered and dropped. The service stays free with a per-user daily limit.
