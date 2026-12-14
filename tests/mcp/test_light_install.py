"""`cra-mcp` runs on the user's computer: installing it must not pull the server stack."""

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERVER_ONLY = {"chromadb", "flashrank", "fastapi", "uvicorn", "google-genai", "pypdf"}


def _name(req: str) -> str:
    return req.split(">")[0].split("=")[0].split("[")[0].split("<")[0].strip().lower()


def test_base_and_mcp_installs_carry_no_server_packages():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    light = {_name(r) for r in project["dependencies"] + project["optional-dependencies"]["mcp"]}
    assert not light & SERVER_ONLY, light & SERVER_ONLY
    server = {_name(r) for r in project["optional-dependencies"]["server"]}
    assert SERVER_ONLY <= server


def test_image_and_ci_install_the_server_extra():
    assert "--extra server" in (ROOT / "Dockerfile").read_text()
    assert ".[server,dev]" in (ROOT / ".github/workflows/ci.yml").read_text()


def test_mcp_client_imports_only_light_modules():
    import ast

    for f in (ROOT / "src/cra/mcp").glob("*.py"):
        for node in ast.walk(ast.parse(f.read_text())):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("cra"):
                assert node.module.startswith("cra.mcp"), (f.name, node.module)
