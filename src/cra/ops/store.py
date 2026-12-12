"""Operational data: the answer cache and a ledger of model calls, tokens and outcomes.

Both live in data/ops.db, apart from user data, so either can be wiped without touching
accounts. Costs are computed only for models with a configured price (MODEL_PRICES): the
free tiers cost nothing, and a made-up price would be worse than no number.
"""

import hashlib
import json
import re
import sqlite3
import threading
import time
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS answer_cache (
  key TEXT PRIMARY KEY,
  answer TEXT NOT NULL,
  created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS llm_usage (
  day TEXT NOT NULL,
  model TEXT NOT NULL,
  calls INTEGER NOT NULL,
  input_tokens INTEGER NOT NULL,
  output_tokens INTEGER NOT NULL,
  PRIMARY KEY (day, model)
);
CREATE TABLE IF NOT EXISTS model_cooldowns (
  model TEXT PRIMARY KEY,
  until REAL NOT NULL,
  reason TEXT,
  updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS chat_outcomes (
  day TEXT NOT NULL,
  outcome TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (day, outcome)
);
"""
_SPACE = re.compile(r"\s+")


def cache_key(question: str, index_version: str, mode: str) -> str:
    """Same question (case, spacing, trailing punctuation aside), same index, same mode."""
    norm = _SPACE.sub(" ", question.strip().lower()).rstrip(" ?.!")
    return hashlib.sha256(f"{index_version}\x00{mode}\x00{norm}".encode()).hexdigest()


class _Db:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, timeout=10)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(_SCHEMA)

    def q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock, self._db:
            return self._db.execute(sql, args).fetchall()


class AnswerCache:
    def __init__(
        self,
        path: Path,
        ttl_s: float = 7 * 86400,
        clock: Callable[[], float] = time.time,
    ):
        self._db = _Db(path)
        self.ttl_s = ttl_s
        self._clock = clock

    def get(self, key: str) -> dict | None:
        rows = self._db.q("SELECT answer, created FROM answer_cache WHERE key = ?", (key,))
        if not rows or rows[0]["created"] < self._clock() - self.ttl_s:
            return None
        return json.loads(rows[0]["answer"])

    def put(self, key: str, answer: dict) -> None:
        now = self._clock()
        self._db.q(
            "INSERT OR REPLACE INTO answer_cache (key, answer, created) VALUES (?, ?, ?)",
            (key, json.dumps(answer), now),
        )
        self._db.q("DELETE FROM answer_cache WHERE created < ?", (now - self.ttl_s,))


def _label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class UsageLedger:
    def __init__(self, path: Path, prices: dict[str, tuple[float, float]] | None = None):
        self._db = _Db(path)
        self.prices = prices or {}

    def record_trace(self, trace: list[dict], day: date) -> None:
        for step in trace:
            if step.get("type") == "llm":
                self.record_call(step.get("model"), step.get("usage") or {}, day)

    def record_call(self, model: str | None, usage: dict, day: date) -> None:
        """One model call, free or paid; tokens are 0 when the provider reports none."""
        self._db.q(
            "INSERT INTO llm_usage (day, model, calls, input_tokens, output_tokens)"
            " VALUES (?, ?, 1, ?, ?) ON CONFLICT (day, model) DO UPDATE SET"
            " calls = calls + 1, input_tokens = input_tokens + excluded.input_tokens,"
            " output_tokens = output_tokens + excluded.output_tokens",
            (
                day.isoformat(),
                str(model or "unknown"),
                int(usage.get("input_tokens", 0)),
                int(usage.get("output_tokens", 0)),
            ),
        )

    def outcome(self, outcome: str, day: date) -> None:
        self._db.q(
            "INSERT INTO chat_outcomes (day, outcome, count) VALUES (?, ?, 1)"
            " ON CONFLICT (day, outcome) DO UPDATE SET count = count + 1",
            (day.isoformat(), outcome),
        )

    def _cost(self, model: str, inp: int, out: int) -> float | None:
        price = self.prices.get(model)
        if price is None:
            return None
        return (inp * price[0] + out * price[1]) / 1_000_000

    def usage(self, until: date, days: int = 14) -> list[dict]:
        since = (until - timedelta(days=days - 1)).isoformat()
        rows = self._db.q(
            "SELECT day, model, calls, input_tokens, output_tokens FROM llm_usage"
            " WHERE day BETWEEN ? AND ? ORDER BY day DESC, model",
            (since, until.isoformat()),
        )
        out = []
        for r in rows:
            row = dict(r)
            row["cost_usd"] = self._cost(r["model"], r["input_tokens"], r["output_tokens"])
            out.append(row)
        return out

    def outcomes(self, until: date, days: int = 14) -> list[dict]:
        since = (until - timedelta(days=days - 1)).isoformat()
        rows = self._db.q(
            "SELECT day, outcome, count FROM chat_outcomes WHERE day BETWEEN ? AND ?"
            " ORDER BY day DESC, outcome",
            (since, until.isoformat()),
        )
        return [dict(r) for r in rows]

    def prometheus(self) -> str:
        """All-time totals in the Prometheus text format (counters only)."""
        lines = [
            "# HELP cra_chat_requests_total Chat requests by outcome.",
            "# TYPE cra_chat_requests_total counter",
        ]
        for r in self._db.q(
            "SELECT outcome, SUM(count) AS n FROM chat_outcomes GROUP BY outcome ORDER BY outcome"
        ):
            lines.append(f'cra_chat_requests_total{{outcome="{_label(r["outcome"])}"}} {r["n"]}')
        totals = self._db.q(
            "SELECT model, SUM(calls) AS calls, SUM(input_tokens) AS i, SUM(output_tokens) AS o"
            " FROM llm_usage GROUP BY model ORDER BY model"
        )
        lines += ["# HELP cra_llm_calls_total Model calls.", "# TYPE cra_llm_calls_total counter"]
        for r in totals:
            lines.append(f'cra_llm_calls_total{{model="{_label(r["model"])}"}} {r["calls"]}')
        lines += [
            "# HELP cra_llm_tokens_total Tokens sent to and received from models.",
            "# TYPE cra_llm_tokens_total counter",
        ]
        for r in totals:
            m = _label(r["model"])
            lines.append(f'cra_llm_tokens_total{{model="{m}",direction="input"}} {r["i"]}')
            lines.append(f'cra_llm_tokens_total{{model="{m}",direction="output"}} {r["o"]}')
        return "\n".join(lines) + "\n"


class MeteredLLM:
    """Wraps a chat client so every successful call lands in the ledger.

    For callers outside /api/chat (example answers, eval answers and judge), whose calls
    would otherwise not show on /admin/usage.
    """

    def __init__(self, inner, ledger: UsageLedger, today: Callable[[], date] | None = None):
        self._inner = inner
        self._ledger = ledger
        self._today = today or (lambda: datetime.now(UTC).date())

    def generate(self, messages, tools):
        resp = self._inner.generate(messages, tools)
        self._ledger.record_call(resp.model, resp.usage, self._today())
        return resp

    def __getattr__(self, name):
        return getattr(self._inner, name)


class CooldownStore:
    """Which models are sitting out and until when (wall clock), shared by every process.

    The database opens on first use, so building a chain that never fails touches nothing.
    """

    def __init__(self, path: Path, now: Callable[[], float] = time.time):
        self._path = Path(path)
        self._now = now
        self._db: _Db | None = None

    def _q(self, sql: str, args: tuple = ()):
        if self._db is None:
            self._db = _Db(self._path)
        return self._db.q(sql, args)

    def set(self, model: str, until: float, reason: str) -> None:
        self._q(
            "INSERT INTO model_cooldowns (model, until, reason, updated) VALUES (?, ?, ?, ?)"
            " ON CONFLICT (model) DO UPDATE SET until = excluded.until,"
            " reason = excluded.reason, updated = excluded.updated",
            (model, until, reason, self._now()),
        )

    def active(self) -> dict[str, float]:
        if self._db is None and not self._path.exists():
            return {}
        rows = self._q("SELECT model, until FROM model_cooldowns WHERE until > ?", (self._now(),))
        return {r["model"]: r["until"] for r in rows}

    def status(self) -> list[dict]:
        if self._db is None and not self._path.exists():
            return []
        now = self._now()
        return [
            {
                "model": r["model"],
                "until": r["until"],
                "seconds_left": max(0, int(r["until"] - now)),
                "reason": r["reason"],
                "active": r["until"] > now,
            }
            for r in self._q("SELECT * FROM model_cooldowns ORDER BY until DESC")
        ]
