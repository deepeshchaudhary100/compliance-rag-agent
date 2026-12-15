from datetime import date

import pytest

from cra.access.store import AccessStore

OWNER = "owner@example.com"


@pytest.fixture
def db(tmp_path):
    return AccessStore(tmp_path / "app.db", owner_email=OWNER, default_limit=10)


def _user(db, email="a@example.com", sub="1", provider="google"):
    return db.upsert_user(provider, sub, email, "Asha", "https://img/a")


def test_new_user_starts_new_with_default_limit(db):
    u = _user(db)
    assert (u.status, u.daily_limit, u.email) == ("new", 10, "a@example.com")


def test_owner_is_approved_without_limit(db):
    u = _user(db, email="Owner@Example.com")
    assert u.status == "approved"
    assert u.daily_limit is None
    assert u.remaining(500) is None


def test_upsert_is_idempotent_and_updates_profile(db):
    a = _user(db)
    b = db.upsert_user("google", "1", "a@example.com", "Asha K", None)
    assert a.id == b.id and b.name == "Asha K"


def test_same_email_other_provider_is_other_user(db):
    assert _user(db).id != _user(db, provider="github").id


def test_request_sets_pending_and_decide_once(db):
    u = _user(db)
    rid = db.create_request(u.id, "Acme", "Engineer", "Testing the agent for audits")
    assert db.get_user(u.id).status == "pending"
    assert [r.id for r in db.pending_requests()] == [rid]
    decision = db.decide(rid, "approve", via="email")
    assert decision.user.status == "approved"
    assert decision.request.status == "approved"
    assert db.decide(rid, "reject", via="admin") is None
    assert db.get_user(u.id).status == "approved"
    assert db.pending_requests() == []


def test_reject(db):
    u = _user(db)
    rid = db.create_request(u.id, "Acme", "Engineer", "Testing the agent for audits")
    assert db.decide(rid, "reject", via="admin").user.status == "rejected"


def test_decide_unknown_request(db):
    assert db.decide(999, "approve", via="admin") is None


def test_update_user_status_and_limit(db):
    u = _user(db)
    db.update_user(u.id, status="revoked", daily_limit=3)
    got = db.get_user(u.id)
    assert (got.status, got.daily_limit) == ("revoked", 3)


def test_usage_counts_per_day(db):
    u = _user(db)
    d1, d2 = date(2026, 12, 11), date(2026, 12, 12)
    db.add_usage(u.id, d1)
    db.add_usage(u.id, d1)
    assert db.used_today(u.id, d1) == 2
    assert db.used_today(u.id, d2) == 0
    assert u.remaining(2) == 8


def test_consent_and_audit_log(db):
    u = _user(db)
    db.record_consent(u.id, "2026-12-11", "1.2.3.4", "UA")
    assert db.has_consent(u.id, "2026-12-11")
    assert not db.has_consent(u.id, "2027-01-01")
    db.log("user:1", "sign_in", "google", "1.2.3.4")
    row = db.recent_log(5)[0]
    assert (row["actor"], row["action"], row["target"]) == ("user:1", "sign_in", "google")


def test_list_users(db):
    _user(db)
    _user(db, email="b@example.com", sub="2")
    assert len(db.list_users()) == 2


# --- personal API tokens --------------------------------------------------------


def test_token_is_shown_once_and_stored_hashed(tmp_path):
    from cra.access.store import AccessStore

    s = AccessStore(tmp_path / "a.db")
    u = s.upsert_user("google", "1", "a@x.com", "A", None)
    token, info = s.create_token(u.id, "laptop")
    assert token.startswith("cra_") and len(token) > 40
    assert info.prefix == token[:12]
    raw = (tmp_path / "a.db").read_bytes()
    assert token.encode() not in raw
    assert s.user_for_token(token).id == u.id
    assert [t.name for t in s.list_tokens(u.id)] == ["laptop"]
    assert s.list_tokens(u.id)[0].last_used_at is not None


def test_revoked_or_unknown_token_finds_nobody(tmp_path):
    from cra.access.store import AccessStore

    s = AccessStore(tmp_path / "a.db")
    u = s.upsert_user("google", "1", "a@x.com", "A", None)
    v = s.upsert_user("google", "2", "v@x.com", "V", None)
    token, info = s.create_token(u.id, "ci")
    assert s.revoke_token(v.id, info.id) is False  # only the owner can revoke
    assert s.user_for_token(token) is not None
    assert s.revoke_token(u.id, info.id) is True
    assert s.user_for_token(token) is None
    assert s.user_for_token("cra_nope") is None
    assert s.user_for_token("") is None


def test_token_limit_per_user(tmp_path):
    import pytest

    from cra.access.store import MAX_TOKENS, AccessStore

    s = AccessStore(tmp_path / "a.db")
    u = s.upsert_user("google", "1", "a@x.com", "A", None)
    for i in range(MAX_TOKENS):
        s.create_token(u.id, f"t{i}")
    with pytest.raises(ValueError, match="tokens"):
        s.create_token(u.id, "one more")


def test_reserve_usage_never_goes_past_the_limit_under_parallel_requests(db):
    from concurrent.futures import ThreadPoolExecutor

    u = _user(db)
    day = date(2026, 12, 15)
    with ThreadPoolExecutor(max_workers=10) as pool:
        got = list(pool.map(lambda _: db.reserve_usage(u.id, day, 3), range(20)))
    assert got.count(True) == 3
    assert db.used_today(u.id, day) == 3
    db.release_usage(u.id, day)  # an answer that failed gives its question back
    assert db.used_today(u.id, day) == 2
    assert db.reserve_usage(u.id, day, 3) is True
    assert db.reserve_usage(u.id, day, 3) is False


def test_reserve_usage_without_a_limit_counts_and_release_never_goes_negative(db):
    u = _user(db)
    day = date(2026, 12, 15)
    assert db.reserve_usage(u.id, day, None) and db.reserve_usage(u.id, day, None)
    assert db.used_today(u.id, day) == 2
    assert db.reserve_usage(u.id, day, 0) is False
    for _ in range(5):
        db.release_usage(u.id, day)
    assert db.used_today(u.id, day) == 0


def test_count_log_by_day_and_actor(db):
    from datetime import UTC, datetime

    db.log("user:1", "doc_upload", "1:a")
    db.log("user:1", "doc_upload", "2:b")
    db.log("user:2", "doc_upload", "3:c")
    today = datetime.now(UTC).date()
    assert db.count_log("doc_upload", today) == 3
    assert db.count_log("doc_upload", today, actor="user:1") == 2
    assert db.count_log("doc_upload", date(2000, 1, 1)) == 0
