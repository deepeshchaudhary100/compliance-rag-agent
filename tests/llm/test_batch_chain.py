"""Showcase jobs (eval, public examples) use the strong Gemini models; user chat does not."""

import re
from pathlib import Path

from cra.config import Settings

ROOT = Path(__file__).resolve().parents[2]


def test_for_batch_swaps_in_the_batch_chain():
    s = Settings(
        _env_file=None,
        model_chain="groq:openai/gpt-oss-120b",
        batch_model_chain="gemini:gemini-4-hydrogen,groq:openai/gpt-oss-120b",
    )
    batch = s.for_batch()
    assert batch.model_chain_list[0] == ("gemini", "gemini-4-hydrogen")
    assert s.model_chain_list[0] == ("openai_compat", "openai/gpt-oss-120b")  # unchanged


def test_for_batch_without_a_batch_chain_keeps_the_chat_chain():
    s = Settings(_env_file=None, model_chain="groq:openai/gpt-oss-120b")
    assert s.for_batch().model_chain == s.model_chain


def _chain(name):
    text = (ROOT / "docker-compose.yml").read_text()
    return re.search(r"\$\{" + name + r":-([^}]+)\}", text).group(1).split(",")


def test_chat_starts_on_groq_and_keeps_the_strong_gemini_models_for_batch_jobs():
    chat, batch = _chain("MODEL_CHAIN"), _chain("BATCH_MODEL_CHAIN")
    assert len(batch) == 10
    # retired: 404 'no longer available to new users'
    assert "gemini:gemini-2.5-flash-lite" not in batch
    strong = {
        "gemini:gemini-4-hydrogen",
        "gemini:gemini-3.8-flash",
        "gemini:gemini-3.6-flash",
        "gemini:gemini-3-flash-preview",
    }
    assert chat[0].startswith("groq:")
    assert not strong & set(chat)
    assert batch[:4] == [
        "gemini:gemini-4-hydrogen",
        "gemini:gemini-3.8-flash",
        "gemini:gemini-3.6-flash",
        "gemini:gemini-3-flash-preview",
    ]


def test_for_eval_uses_the_eval_chain():
    s = Settings(
        _env_file=None,
        model_chain="groq:openai/gpt-oss-120b",
        batch_model_chain="gemini:gemini-4-hydrogen,groq:openai/gpt-oss-120b",
        eval_model_chain="gemini:gemini-4-hydrogen,gemini:gemini-3.8-flash",
    )
    assert [m for _, m in s.for_eval().model_chain_list] == [
        "gemini-4-hydrogen",
        "gemini-3.8-flash",
    ]


def test_user_chat_is_groq_then_only_gemma():
    # The Gemini models' quota is kept for the eval and the public examples; Gemma, the
    # weakest with the biggest quota (14,400/day), is chat's last resort.
    chat = _chain("MODEL_CHAIN")
    assert all(e.startswith("groq:") for e in chat[:-1])
    assert chat[-1] == "gemini:gemma-4-31b-it"


def test_eval_uses_every_model_strong_gemini_first():
    # No separate eval chain: the eval runs on the batch chain, which has every model.
    text = (ROOT / "docker-compose.yml").read_text()
    assert "EVAL_MODEL_CHAIN" not in text
    batch = set(_chain("BATCH_MODEL_CHAIN"))
    assert set(_chain("MODEL_CHAIN")) <= batch
