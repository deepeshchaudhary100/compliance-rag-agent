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
