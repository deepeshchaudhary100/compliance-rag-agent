"""Outgoing email: SMTP (Resend) in production, log-only when SMTP is not configured."""

import smtplib
from email.message import EmailMessage
from typing import Protocol

from cra.config import Settings
from cra.logging import get_logger

log = get_logger("cra.mail")


class Mailer(Protocol):
    def send(self, to: str, subject: str, body: str) -> bool: ...


class LogMailer:
    """Used when SMTP_PASSWORD is unset: the message is logged instead of sent."""

    def send(self, to: str, subject: str, body: str) -> bool:
        log.warning("mail_not_configured", to=to, subject=subject)
        return False


class SmtpMailer:
    def __init__(self, host: str, port: int, user: str, password: str, sender: str):
        self.host, self.port, self.user, self.password, self.sender = (
            host,
            port,
            user,
            password,
            sender,
        )

    def send(self, to: str, subject: str, body: str) -> bool:
        msg = EmailMessage()
        msg["From"] = self.sender
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)
        try:
            with smtplib.SMTP_SSL(self.host, self.port, timeout=20) as smtp:
                smtp.login(self.user, self.password)
                smtp.send_message(msg)
        except (OSError, smtplib.SMTPException) as exc:
            # A mail outage must not break sign-up; the request is still in /admin.
            log.error("mail_failed", to=to, subject=subject, error=str(exc))
            return False
        log.info("mail_sent", to=to, subject=subject)
        return True


def build_mailer(settings: Settings) -> Mailer:
    if not settings.smtp_password:
        return LogMailer()
    return SmtpMailer(
        settings.smtp_host,
        settings.smtp_port,
        settings.smtp_user,
        settings.smtp_password,
        settings.mail_from,
    )
