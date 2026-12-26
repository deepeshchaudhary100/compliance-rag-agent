"""Every free model is used: user chat and the batch jobs (eval, examples) share one
best-first chain, so no model's daily quota sits idle."""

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


def test_chat_and_batch_use_every_model_strong_gemini_first():
    chat, batch = _chain("MODEL_CHAIN"), _chain("BATCH_MODEL_CHAIN")
    assert len(batch) == 10
    # retired: 404 'no longer available to new users'
    assert "gemini:gemini-2.5-flash-lite" not in batch
    assert batch[:4] == [
        "gemini:gemini-4-hydrogen",
        "gemini:gemini-3.8-flash",
        "gemini:gemini-3.6-flash",
        "gemini:gemini-3-flash-preview",
    ]
    assert chat == batch  # no model is held back from chat


def test_flash_lite_answers_before_gpt_oss():
    # Dec 23 and 25 evals: gemini-3.5-flash-lite answered 51 of its 54 answerable questions,
    # gpt-oss-120b 38 of 60 (the rest were "I don't know"), and with lower faithfulness.
    chain = _chain("MODEL_CHAIN")
    assert chain.index("gemini:gemini-3.5-flash-lite") < chain.index("groq:openai/gpt-oss-120b")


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


def test_gemma_with_the_biggest_quota_is_the_last_resort():
    # Gemma (14,400/day, no tools) answers when every other model is out for the day.
    assert _chain("MODEL_CHAIN")[-1] == "gemini:gemma-4-31b-it"


def test_eval_uses_every_model_strong_gemini_first():
    # No separate eval chain: the eval runs on the batch chain, which has every model.
    text = (ROOT / "docker-compose.yml").read_text()
    assert "EVAL_MODEL_CHAIN" not in text
    batch = set(_chain("BATCH_MODEL_CHAIN"))
    assert set(_chain("MODEL_CHAIN")) <= batch
