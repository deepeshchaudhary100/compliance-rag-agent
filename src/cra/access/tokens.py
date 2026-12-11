"""Signed, expiring tokens for the Approve / Reject links in owner emails."""

from itsdangerous import BadData, URLSafeTimedSerializer

DECISION_MAX_AGE = 48 * 3600
_SALT = "cra-access-decision"


def make_token(secret: str, request_id: int, action: str) -> str:
    return URLSafeTimedSerializer(secret, salt=_SALT).dumps({"r": request_id, "a": action})


def read_token(secret: str, token: str, max_age: int = DECISION_MAX_AGE) -> tuple[int, str] | None:
    try:
        data = URLSafeTimedSerializer(secret, salt=_SALT).loads(token, max_age=max_age)
    except BadData:
        return None
    if not isinstance(data, dict) or data.get("a") not in {"approve", "reject"}:
        return None
    if not isinstance(data.get("r"), int):
        return None
    return data["r"], data["a"]
