"""Boundary, construction, and slash-command tests for Gradio and Open WebUI portals."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import httpx

from portals.openwebui_pipe import PIPE_VERSION, Pipe
from trade_doc_reconciler import API_VERSION
from trade_doc_reconciler.gradio_demo import build_gradio_app
from trade_doc_reconciler.portal_presets import PortalAPIClient, build_demo_presets

FORBIDDEN_PORTAL_IMPORTS: frozenset[str] = frozenset(
    {
        "trade_doc_reconciler.reconciler",
        "trade_doc_reconciler.gatekeeper",
        "trade_doc_reconciler.checkpoints",
        "trade_doc_reconciler.audit_logger",
        "trade_doc_reconciler.security",
        "trade_doc_reconciler.app",
    }
)


def _imported_modules(file_path: Path) -> set[str]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            found.add(node.module)
    return found


def test_portals_preserve_governance_api_boundary() -> None:
    """Verify neither portal bypasses the Governance API via direct internal imports."""
    for rel in (
        "src/trade_doc_reconciler/portal_presets.py",
        "src/trade_doc_reconciler/gradio_demo.py",
        "portals/openwebui_pipe.py",
    ):
        imports = _imported_modules(Path(rel))
        violations = imports & FORBIDDEN_PORTAL_IMPORTS
        assert not violations, f"{rel} illegally imported {violations}"


def test_build_gradio_app_smoke() -> None:
    """Verify Gradio Blocks portal constructs cleanly with zero launch side effects."""
    demo = build_gradio_app(default_api_url="http://127.0.0.1:8000")
    assert demo is not None
    assert f"v{API_VERSION}" in str(getattr(demo, "title", ""))


def test_portal_api_client_forwards_bearer_token() -> None:
    """Verify PortalAPIClient sends Bearer JWT and parses /reconcile responses."""
    seen: dict[str, Any] = {}

    def _handler(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json={"report": {"matched": True}})

    client = PortalAPIClient(
        base_url="https://reconciler.test",
        transport=httpx.MockTransport(_handler),
    )
    preset = next(iter(build_demo_presets().values()))
    code, body = client.reconcile(bearer_token="op-jwt-token", packet=preset)
    assert code == 200
    assert body["report"]["matched"] is True
    assert seen["path"] == "/reconcile"
    assert seen["auth"] == "Bearer op-jwt-token"


def test_openwebui_pipe_slash_commands_and_role_separation() -> None:
    """Verify Open WebUI Pipe routes slash commands with separate Operator/Approver JWTs."""
    calls: list[tuple[str, str, str | None]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        calls.append(
            (request.method, request.url.path, request.headers.get("authorization"))
        )
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok", "version": API_VERSION})
        if request.url.path == "/audit/anchor":
            return httpx.Response(200, json={"chain_valid": True})
        if request.url.path == "/metrics/summary":
            return httpx.Response(200, json={"matched_packets": 1})
        if request.url.path == "/reconcile":
            payload = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={"report": {"run_id": payload["run_id"], "matched": True}},
            )
        if request.url.path == "/actions/erp-payment":
            return httpx.Response(
                200,
                json={"status": "pending_approval", "checkpoint_id": "chk_" + "a" * 24},
            )
        if request.url.path.startswith("/hitl/"):
            return httpx.Response(200, json={"status": "approved"})
        return httpx.Response(404, json={"detail": "not found"})

    pipe = Pipe(transport=httpx.MockTransport(_handler))
    pipe.valves.API_BASE_URL = "https://reconciler.test"
    pipe.valves.OPERATOR_BEARER_TOKEN = "op-scoped-jwt"
    pipe.valves.APPROVER_BEARER_TOKEN = "approver-scoped-jwt"

    assert pipe.pipes()[0]["name"] == f"Trade-Doc Reconciler (v{PIPE_VERSION})"
    assert f"v{PIPE_VERSION}" in pipe.pipe({"messages": [{"role": "user", "content": "/help"}]})
    assert '"status": "ok"' in pipe.pipe(
        {"messages": [{"role": "user", "content": "/health"}]}
    )
    assert '"chain_valid": true' in pipe.pipe(
        {"messages": [{"role": "user", "content": "/anchor"}]}
    )
    assert '"matched_packets": 1' in pipe.pipe(
        {"messages": [{"role": "user", "content": "/kpis"}]}
    )
    assert "owui_clean_001" in pipe.pipe(
        {"messages": [{"role": "user", "content": "/reconcile clean"}]}
    )
    assert "pending_approval" in pipe.pipe(
        {
            "messages": [
                {
                    "role": "user",
                    "content": (
                        f"/stage-erp run_1 INV-1 PO-1 {'b' * 64} 90000.00"
                    ),
                }
            ]
        }
    )
    assert '"status": "approved"' in pipe.pipe(
        {
            "messages": [
                {
                    "role": "user",
                    "content": f"/approve chk_{'a' * 24} Verified B/L",
                }
            ]
        }
    )

    auth_by_path = {path: auth for _m, path, auth in calls}
    assert auth_by_path["/reconcile"] == "Bearer op-scoped-jwt"
    assert auth_by_path["/actions/erp-payment"] == "Bearer op-scoped-jwt"
    assert auth_by_path[f"/hitl/chk_{'a' * 24}/resolve"] == "Bearer approver-scoped-jwt"
