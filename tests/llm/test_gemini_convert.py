from cra.llm.base import Message, ToolCall
from cra.llm.gemini import to_contents


def test_to_contents_roles_and_system():
    system, contents = to_contents(
        [
            Message("system", "be careful"),
            Message("user", "hi"),
            Message("assistant", "", tool_calls=[ToolCall("search_controls", {"query": "x"})]),
            Message("tool", '{"results": []}', tool_name="search_controls"),
        ]
    )
    assert system == "be careful"
    assert [c.role for c in contents] == ["user", "model", "user"]
    assert contents[1].parts[0].function_call.name == "search_controls"
    assert contents[2].parts[0].function_response.name == "search_controls"


def test_embedder_without_key_constructs_lazily(tmp_path):
    import pytest

    from cra.config import Settings
    from cra.llm.gemini import GeminiEmbedder

    emb = GeminiEmbedder(Settings(_env_file=None, gemini_api_key=None))
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY"):
        emb.embed(["x"], task="query")


def test_missing_model_is_unavailable_so_the_chain_moves_on():
    from google.genai import errors

    from cra.config import Settings
    from cra.llm.base import LLMUnavailable
    from cra.llm.gemini import GeminiChat

    class Models:
        def generate_content(self, **kw):
            raise errors.APIError(404, {"error": {"message": "model not found"}})

    class Client:
        models = Models()

    chat = GeminiChat(Settings(_env_file=None), client=Client(), model="gemini-old")
    import pytest

    with pytest.raises(LLMUnavailable, match="gemini-old"):
        chat.generate([], [])


def test_daily_quota_gives_up_without_retry_sleeps():
    from google.genai import errors

    from cra.config import Settings
    from cra.llm.base import LLMUnavailable
    from cra.llm.gemini import GeminiChat

    calls = []

    class Models:
        def generate_content(self, **kw):
            calls.append(1)
            raise errors.APIError(
                429,
                {"error": {"message": "Quota exceeded: GenerateRequestsPerDayPerProjectPerModel"}},
            )

    class Client:
        models = Models()

    import pytest

    with pytest.raises(LLMUnavailable):
        GeminiChat(Settings(_env_file=None), client=Client()).generate([], [])
    assert len(calls) == 1


# --- text-only models (Gemma): no tools, no system instruction --------------------------


def test_text_only_contents_fold_system_and_tools_into_text():
    from cra.llm.base import Message, ToolCall
    from cra.llm.gemini import to_text_contents

    msgs = [
        Message("system", "Be brief."),
        Message("user", "What is SC-7?"),
        Message("assistant", "", tool_calls=[ToolCall("search_controls", {"query": "SC-7"})]),
        Message("tool", '{"results": []}', tool_name="search_controls"),
    ]
    contents = to_text_contents(msgs)
    assert [c.role for c in contents] == ["user", "model", "user"]
    first = contents[0].parts[0].text
    assert first.startswith("Be brief.") and "What is SC-7?" in first
    assert "search_controls" in contents[1].parts[0].text
    assert '{"results": []}' in contents[2].parts[0].text
    assert all(
        p.function_call is None and p.function_response is None for c in contents for p in c.parts
    )


def test_text_only_model_is_called_without_tools_or_system():
    from cra.config import Settings
    from cra.llm.base import Message
    from cra.llm.gemini import GeminiChat

    seen = {}

    class Resp:
        candidates = []
        usage_metadata = None

    class Models:
        def generate_content(self, **kw):
            seen.update(kw)
            return Resp()

    class Client:
        models = Models()

    chat = GeminiChat(Settings(_env_file=None), client=Client(), model="gemma-4-31b-it")
    assert chat.supports_tools is False
    chat.generate([Message("system", "S"), Message("user", "Q")], [{"name": "t", "parameters": {}}])
    assert seen["config"].tools is None
    assert seen["config"].system_instruction is None
