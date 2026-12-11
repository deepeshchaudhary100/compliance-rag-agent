# Access control Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Public demo plus Google/GitHub sign-in, request form, owner approval by email or `/admin`, per-user daily quota, clickwrap consent, legal pages, examples and index progress.

**Architecture:** A new `cra.access` package holds a SQLite repository (`AccessStore`), a mailer (SMTP or log-only), signed decision tokens and an OAuth adapter (Authlib for real, a fake in tests). `cra.api.app` wires them in through `create_app(..., access_store, mailer, oauth)`; chat access is "admin by basic auth, or approved user under quota, or anonymous when `ALLOW_ANONYMOUS`".

**Tech Stack:** FastAPI, Starlette `SessionMiddleware`, Authlib, itsdangerous, sqlite3, smtplib.

**Spec:** `docs/superpowers/specs/2026-12-11-access-control-design.md`

## Global Constraints
- Python 3.12; ruff line length 100; tests with fakes only (no network).
- Secrets only from `.env`: `SESSION_SECRET`, OAuth client secrets, `SMTP_PASSWORD`, basic auth.
- Session cookie `HttpOnly`, `SameSite=Lax`, `Secure` when `PUBLIC_URL` is https, 7 days.
- Only verified emails are accepted.
- Decision tokens: signed, 48 h, act only on `pending` requests, GET shows a confirm page, POST acts.
- Default daily limit 10; the owner (`OWNER_EMAIL`) is auto-approved with no limit.
- Every sign-in, request, decision and admin change goes to `audit_log`.
- Consent: login refuses without `accept=<TERMS_VERSION>`; each acceptance stored with IP and user agent.

## Review Focus
- A user whose status changes to revoked while signed in must lose chat at once (checked per request, not cached in the cookie).
- A decision link clicked twice, or after a decision in `/admin`, must not change anything.
- A GitHub account whose primary email is unverified must be refused.
- Quota counts only successful answers; a 503 from the model does not use a question.
- User-supplied text (company, role, purpose, name) is escaped in emails and admin HTML.

---

### Task 1: AccessStore (SQLite)
**Files:** Create `src/cra/access/store.py`; Test `tests/access/test_store.py`.
**Produces:** `AccessStore(path, owner_email, default_limit)` with `upsert_user`, `get_user`, `record_consent`, `create_request`, `get_request`, `pending_requests`, `decide(request_id, action, via) -> Decision | None`, `update_user`, `list_users`, `used_today`, `add_usage`, `log`, `recent_log`. `User` dataclass with `remaining(used)`.
- [ ] Tests: owner auto-approved unlimited; new user `new` with limit 10; request sets `pending`; decide twice returns None second time; usage per day; audit rows.
- [ ] Implement; run `pytest tests/access -q`; commit.

### Task 2: Mailer and decision tokens
**Files:** `src/cra/access/mailer.py`, `src/cra/access/tokens.py`; tests `tests/access/test_mailer_tokens.py`.
**Produces:** `Mailer` protocol `send(to, subject, body)`; `SmtpMailer`, `LogMailer`, `build_mailer(settings)`; `make_token(secret, request_id, action)`, `read_token(secret, token, max_age) -> (request_id, action) | None`.
- [ ] Tests: round trip; tampered and expired tokens → None; SmtpMailer builds a message with From/To/Subject (smtplib patched).
- [ ] Implement; commit.

### Task 3: OAuth adapter
**Files:** `src/cra/access/oauth.py`; test `tests/access/test_oauth.py`.
**Produces:** `Identity(provider, sub, email, name, avatar_url, email_verified)`; `AuthlibOAuth(settings)` with `providers`, `async login(request, provider, redirect_uri)`, `async identity(request, provider)`; `github_identity(user, emails)` and `google_identity(userinfo)` pure helpers.
- [ ] Tests on the pure helpers (verified primary email, unverified refused).
- [ ] Implement; commit.

### Task 4: Routes and wiring
**Files:** `src/cra/access/routes.py`, `src/cra/api/app.py`, `src/cra/config.py`; tests `tests/api/test_access_flow.py`, update `tests/api/test_app.py`.
- [ ] Tests: login without consent 400; full flow fake OAuth → consent stored → request → owner email with links → GET decide confirm page → POST decide approves → applicant email → chat works, quota decrements, 11th question 429; revoked user 403; admin page needs basic auth; owner unlimited; demo audit public, upload needs access; `/healthz` progress; `/api/examples`.
- [ ] Implement; commit.

### Task 5: Index progress and examples
**Files:** `src/cra/index/store.py`, `scripts/build_examples.py`; tests in `tests/index/test_embed_pacing.py`.
- [ ] Test progress.json written after each batch; implement; commit.

### Task 6: UI, legal pages, docs, deploy config
**Files:** `src/cra/api/static/{index.html,app.js,styles.css,terms.html,privacy.html}`, `.env.example`, `README.md`, `SECURITY.md`, `deploy/README.md`, `docs/adr/0007-access-control.md`, `pyproject.toml`.
- [ ] UI states: signed out (consent + buttons), new (form), pending, rejected/revoked, approved (chat + quota). General-answer label styled.
- [ ] Full suite + ruff; commit.
