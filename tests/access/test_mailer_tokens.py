import time

from cra.access import mailer as mailer_mod
from cra.access.mailer import LogMailer, SmtpMailer, build_mailer
from cra.access.tokens import make_token, read_token
from cra.config import Settings


def test_token_round_trip():
    t = make_token("s3cret", 7, "approve")
    assert read_token("s3cret", t) == (7, "approve")


def test_token_wrong_secret_or_tampered():
    t = make_token("s3cret", 7, "approve")
    assert read_token("other", t) is None
    assert read_token("s3cret", t[:-2] + "xx") is None
    assert read_token("s3cret", "garbage") is None


def test_token_expired(monkeypatch):
    t = make_token("s3cret", 7, "reject")
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 49 * 3600)
    assert read_token("s3cret", t, max_age=48 * 3600) is None


def test_smtp_mailer_sends(monkeypatch):
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent["host"] = (host, port)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def login(self, user, pw):
            sent["login"] = (user, pw)

        def send_message(self, msg):
            sent["msg"] = msg

    monkeypatch.setattr(mailer_mod.smtplib, "SMTP_SSL", FakeSMTP)
    SmtpMailer("smtp.x", 465, "resend", "key", "App <a@x.com>").send("b@y.com", "Hi", "Body")
    assert sent["host"] == ("smtp.x", 465)
    assert sent["login"] == ("resend", "key")
    assert sent["msg"]["To"] == "b@y.com"
    assert sent["msg"]["From"] == "App <a@x.com>"
    assert sent["msg"]["Subject"] == "Hi"
    assert "Body" in sent["msg"].get_content()


def test_smtp_mailer_swallows_errors(monkeypatch):
    def boom(*a, **k):
        raise OSError("down")

    monkeypatch.setattr(mailer_mod.smtplib, "SMTP_SSL", boom)
    assert SmtpMailer("h", 465, "u", "p", "f@x.com").send("b@y.com", "s", "b") is False


def test_build_mailer_without_password_logs():
    assert isinstance(build_mailer(Settings(_env_file=None)), LogMailer)
    s = Settings(_env_file=None, smtp_password="k")
    assert isinstance(build_mailer(s), SmtpMailer)
