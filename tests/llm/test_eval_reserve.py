"""While an eval is running or paused, user chat uses only the reserve model (Gemma),
so every other model's quota goes to the eval."""

from cra.llm.base import LLMResponse
from cra.llm.providers import EvalReserve


class Named:
    def __init__(self, name):
        self.name = name

    def generate(self, messages, tools):
        return LLMResponse(text=self.name, tool_calls=[], usage={})


def _valid(tmp_path):
    (tmp_path / "results.json").write_text('{"dense_fallbacks": 0}')


def test_normal_chain_when_no_eval_is_in_progress(tmp_path):
    _valid(tmp_path)
    chat = EvalReserve(Named("groq"), Named("gemma"), tmp_path)
    assert chat.generate([], []).text == "groq"


def test_reserve_model_while_an_eval_runs(tmp_path):
    _valid(tmp_path)
    (tmp_path / "running").touch()
    chat = EvalReserve(Named("groq"), Named("gemma"), tmp_path)
    assert chat.generate([], []).text == "gemma"


def test_reserve_model_while_an_eval_is_paused(tmp_path):
    _valid(tmp_path)
    (tmp_path / "checkpoint.jsonl").write_text("{}\n")
    chat = EvalReserve(Named("groq"), Named("gemma"), tmp_path)
    assert chat.generate([], []).text == "gemma"
    (tmp_path / "checkpoint.jsonl").unlink()  # eval finished: back to normal
    assert chat.generate([], []).text == "groq"


def test_reserve_model_until_a_valid_eval_exists(tmp_path):
    import json

    chat = EvalReserve(Named("groq"), Named("gemma"), tmp_path)
    assert chat.generate([], []).text == "gemma"  # no results yet
    (tmp_path / "results.json").write_text(json.dumps({"retrieval": {}}))
    assert chat.generate([], []).text == "gemma"  # old results, cannot prove a full search
    (tmp_path / "results.json").write_text(json.dumps({"dense_fallbacks": 3}))
    assert chat.generate([], []).text == "gemma"  # keyword-only results
    (tmp_path / "results.json").write_text(json.dumps({"dense_fallbacks": 0}))
    assert chat.generate([], []).text == "groq"  # a complete, valid eval


def _data(tmp_path):
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    (eval_dir / "results.json").write_text('{"dense_fallbacks": 0}')
    return eval_dir


def test_reserve_model_while_a_new_eval_is_requested(tmp_path):
    eval_dir = _data(tmp_path)
    (eval_dir / "run-requested").touch()
    assert EvalReserve(Named("groq"), Named("gemma"), eval_dir).generate([], []).text == "gemma"


def test_reserve_model_while_a_reindex_is_pending_or_running(tmp_path):
    import json

    eval_dir = _data(tmp_path)
    chat = EvalReserve(Named("groq"), Named("gemma"), eval_dir)
    assert chat.generate([], []).text == "groq"
    (tmp_path / "raw").mkdir()
    (tmp_path / "raw" / "reindex-requested").touch()
    assert chat.generate([], []).text == "gemma"
    (tmp_path / "raw" / "reindex-requested").unlink()
    (tmp_path / "index").mkdir()
    from datetime import UTC, datetime

    now = datetime.now(UTC).isoformat()
    (tmp_path / "index" / "progress.json").write_text(
        json.dumps({"embedded": 5, "total": 9, "updated_at": now})
    )
    assert chat.generate([], []).text == "gemma"
    (tmp_path / "index" / "progress.json").write_text(
        json.dumps({"embedded": 9, "total": 9, "updated_at": now})
    )
    assert chat.generate([], []).text == "groq"


def test_reserve_model_while_the_index_is_only_partly_built(tmp_path):
    eval_dir = _data(tmp_path)
    (tmp_path / "index").mkdir()
    (tmp_path / "index" / "partial.json").write_text("{}")
    assert EvalReserve(Named("groq"), Named("gemma"), eval_dir).generate([], []).text == "gemma"
