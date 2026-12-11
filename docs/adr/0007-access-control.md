# ADR 0007: Sign-in, owner-approved access and daily quotas

Status: accepted, 2026-12-11

## Context
The live agent sat behind one shared basic-auth password, so nobody could try it without asking for the password, and there was no way to see who used it or to limit one person. The model runs on free tiers, so open access would drain the daily quota in minutes. The project is a personal research tool, so terms of use and recorded consent are needed before strangers use it.

## Decision
- The page, the pre-generated examples and the demo audit are public. The live agent and own-snapshot audit need access.
- Sign-in with Google (OpenID Connect, PKCE) or GitHub through Authlib. Only verified emails are accepted. No passwords are stored.
- Clickwrap: the sign-in buttons work only after ticking "18+ and agree to the Terms and Privacy Policy". The server refuses `/auth/{provider}/login` without `accept=<TERMS_VERSION>` and stores each acceptance with time, IP and user agent. Bumping `TERMS_VERSION` makes everyone accept again.
- New users fill a short form. The owner gets an email with signed Approve and Reject links (itsdangerous, 48 h). A link opens a confirm page and acts only on POST, so mail scanners that prefetch links cannot approve anything; a request is decided once, whichever channel comes first. `/admin` (basic auth) lists requests and users, approves, rejects, revokes and sets limits, and shows the activity log.
- Approved users get `DEFAULT_DAILY_LIMIT` answered questions per UTC day; a model outage does not use the quota. The owner (`OWNER_EMAIL`) is approved automatically with no limit. User status is read from the database on every request, so revoking takes effect at once.
- State lives in SQLite (`data/app.db`, WAL mode) behind a small repository class. Sessions are signed cookies (`HttpOnly`, `SameSite=Lax`, `Secure` on HTTPS, 7 days). Browser POSTs from another origin are refused.
- Email goes out over SMTP to Resend from `notify.vexibit.com`; without `SMTP_PASSWORD` messages are only logged, and a mail failure never blocks sign-up.

## Alternatives
- Hosted auth (Auth0, Clerk, Supabase Auth): less code, but another vendor, secret and outage point for a handful of users.
- Hosted Postgres (Neon, Vercel): needed when the app runs on several servers; here it adds latency and a secret. Swapping the repository class is the migration path.
- Open sign-up with quotas only: simpler, but anyone could burn the free model quota with throwaway accounts.
