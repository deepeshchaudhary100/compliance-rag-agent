"""While an eval is running or paused, user chat uses only the reserve model (Gemma),
so every other model's quota goes to the eval."""

from cra.llm.base import LLMResponse
from cra.llm.providers import EvalReserve


class Named:
    def __init__(self, name):
        self.name = name

    def generate(self, messages, tools):
        return LLMResponse(text=self.name, tool_calls=[], usage={})


def test_normal_chain_when_no_eval_is_in_progress(tmp_path):
    chat = EvalReserve(Named("groq"), Named("gemma"), tmp_path)
    assert chat.generate([], []).text == "groq"


def test_reserve_model_while_an_eval_runs(tmp_path):
    (tmp_path / "running").touch()
    chat = EvalReserve(Named("groq"), Named("gemma"), tmp_path)
    assert chat.generate([], []).text == "gemma"


def test_reserve_model_while_an_eval_is_paused(tmp_path):
    (tmp_path / "checkpoint.jsonl").write_text("{}\n")
    chat = EvalReserve(Named("groq"), Named("gemma"), tmp_path)
    assert chat.generate([], []).text == "gemma"
    (tmp_path / "checkpoint.jsonl").unlink()  # eval finished: back to normal
    assert chat.generate([], []).text == "groq"
