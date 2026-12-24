import pytest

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


SKIP = b"skip_thought_signature_validator"


def _turn(raw=None, model=None):
    return [
        Message("user", "hi"),
        Message(
            "assistant",
            "",
            tool_calls=[ToolCall("search_controls", {"q": "x"}), ToolCall("get_control", {})],
            raw=raw,
            model=model,
        ),
        Message("tool", "{}", tool_name="search_controls"),
    ]


def test_tool_call_from_groq_gets_a_placeholder_signature():
    # Groq started the turn, Gemini continues it: Gemini 3 rejects a function call
    # without a thought signature, so the documented placeholder goes on the first call.
    _, contents = to_contents(_turn(raw={"role": "assistant"}, model="openai_compat:gpt-oss"))
    parts = contents[1].parts
    assert parts[0].thought_signature == SKIP
    assert parts[1].thought_signature is None


def test_same_gemini_model_keeps_its_real_signature():
    from google.genai import types

    raw = types.Content(
        role="model",
        parts=[
            types.Part(
                function_call=types.FunctionCall(name="search_controls", args={}),
                thought_signature=b"real",
            )
        ],
    )
    _, contents = to_contents(_turn(raw=raw, model="gemini:gemini-x"), model="gemini-x")
    assert contents[1] is raw


def test_other_gemini_model_signature_is_not_reused():
    # Signatures only work with the model that made them.
    from google.genai import types

    raw = types.Content(
        role="model",
        parts=[
            types.Part(
                function_call=types.FunctionCall(name="search_controls", args={}),
                thought_signature=b"real",
            )
        ],
    )
    _, contents = to_contents(_turn(raw=raw, model="gemini:gemini-a"), model="gemini-b")
    assert contents[1].parts[0].thought_signature == SKIP


def test_signature_rejection_moves_the_chain_on_without_benching_the_model():
    import pytest
    from google.genai import errors

    from cra.config import Settings
    from cra.llm.base import LLMUnavailable
    from cra.llm.gemini import GeminiChat

    class Models:
        def generate_content(self, **kw):
            raise errors.APIError(
                400,
                {
                    "error": {
                        "message": "Function call is missing a thought_signature in "
                        "functionCall parts.",
                        "status": "INVALID_ARGUMENT",
                    }
                },
            )

    class Client:
        models = Models()

    chat = GeminiChat(Settings(_env_file=None, gemini_api_key="k"), client=Client(), model="m")
    with pytest.raises(LLMUnavailable) as info:
        chat.generate(_turn(), [{"name": "search_controls", "description": "d", "parameters": {}}])
    assert info.value.retry_after == 0


def test_query_embedding_gives_up_fast_document_embedding_rides_it_out():
    import pytest
    from google.genai import errors

    from cra.config import Settings
    from cra.llm.base import LLMUnavailable
    from cra.llm.gemini import GeminiEmbedder

    calls = []

    class Models:
        def embed_content(self, **kw):
            calls.append(1)
            raise errors.APIError(429, {"error": {"message": "per minute"}})

    class Client:
        models = Models()

    emb = GeminiEmbedder(Settings(_env_file=None, gemini_api_key="k"), client=Client())
    emb._sleep = lambda s: None
    with pytest.raises(LLMUnavailable):
        emb.embed(["q"], task="query")
    assert len(calls) == 2  # one retry, then the keyword fallback answers


def test_preview_models_use_the_v1beta_api(monkeypatch):
    """Preview models are served on v1beta only: on v1 they answer 404 and sit out."""
    from cra.config import Settings
    from cra.llm import gemini

    seen = []
    monkeypatch.setattr(gemini, "make_client", lambda s, api_version=None: seen.append(api_version))
    s = Settings(_env_file=None, gemini_api_key="k")
    _ = gemini.GeminiChat(s, model="gemini-3-flash-preview").client
    _ = gemini.GeminiChat(s, model="gemini-3.6-flash").client
    assert seen == ["v1beta", None]


@pytest.mark.parametrize("code", [503, 504])
def test_an_outage_hands_chat_to_the_next_model_without_retries(code):
    """504 DEADLINE_EXCEEDED arrived after the 30 s timeout, three times in a row, before
    the chain moved on: most of the eval's 118 s p95. Now one try, then the next model."""
    from google.genai import errors

    from cra.config import Settings
    from cra.llm.base import LLMUnavailable
    from cra.llm.gemini import GeminiChat

    calls = []

    class Models:
        def generate_content(self, **kw):
            calls.append(1)
            raise errors.APIError(code, {"error": {"message": "DEADLINE_EXCEEDED"}})

    class Client:
        models = Models()

    chat = GeminiChat(Settings(_env_file=None), client=Client(), model="gemini-3.8-flash")
    with pytest.raises(LLMUnavailable):
        chat.generate([], [])
    assert calls == [1]
