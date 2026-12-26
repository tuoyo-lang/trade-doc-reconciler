"""Boundary, sandbox auth, Render blueprint, and portal tests."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from portals.openwebui_pipe import PIPE_VERSION, Pipe
from trade_doc_reconciler import API_VERSION
from trade_doc_reconciler.gradio_demo import (
    _randomize_packet_ids,
    _resolve_bearer_token,
    _resolve_server_binding,
    build_gradio_app,
)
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


def test_sandbox_jwt_fallback_override_and_zero_html_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify server-side sandbox JWTs work on blank input and never enter UI config."""
    op_secret = "sandbox-op-jwt-never-expose-in-dom"
    mgr_secret = "sandbox-approver-jwt-never-expose-in-dom"
    monkeypatch.setenv("SANDBOX_OPERATOR_JWT", op_secret)
    monkeypatch.setenv("SANDBOX_APPROVER_JWT", mgr_secret)

    assert _resolve_bearer_token("", "SANDBOX_OPERATOR_JWT") == op_secret
    assert _resolve_bearer_token("   ", "SANDBOX_APPROVER_JWT") == mgr_secret
    assert _resolve_bearer_token("custom-caller-jwt", "SANDBOX_OPERATOR_JWT") == (
        "custom-caller-jwt"
    )

    demo = build_gradio_app(default_api_url="https://api.example.test")
    config_obj: Any = (
        demo.get_config_file()
        if hasattr(demo, "get_config_file")
        else getattr(demo, "config", {})
    )
    assert isinstance(config_obj, dict) and config_obj
    serialized = json.dumps(config_obj)
    assert op_secret not in serialized
    assert mgr_secret not in serialized
    assert "Sandbox Auth Mode" in serialized


def test_randomize_packet_ids_preserves_three_way_links() -> None:
    """Verify ID randomization updates PO/Invoice/BL links cohesively and uniquely."""
    split_packet = build_demo_presets()["Split Bills of Lading (12 MT + 8 MT)"]
    raw = json.dumps(split_packet)
    out1 = json.loads(_randomize_packet_ids(raw))
    out2 = json.loads(_randomize_packet_ids(raw))

    assert out1["run_id"] != split_packet["run_id"]
    assert out1["run_id"] != out2["run_id"]
    po_num = out1["purchase_order"]["po_number"]
    assert out1["commercial_invoice"]["po_number"] == po_num
    assert out1["commercial_invoice"]["invoice_number"].startswith("INV-DEMO-")
    assert len(out1["bills_of_lading"]) == 2
    assert all(bl["po_number"] == po_num for bl in out1["bills_of_lading"])
    assert out1["bills_of_lading"][0]["bl_number"] != out1["bills_of_lading"][1]["bl_number"]


def test_resolve_server_binding_respects_render_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Render injected PORT takes precedence over GRADIO_SERVER_PORT."""
    monkeypatch.delenv("GRADIO_SERVER_NAME", raising=False)
    monkeypatch.delenv("PORT", raising=False)
    monkeypatch.delenv("GRADIO_SERVER_PORT", raising=False)
    assert _resolve_server_binding() == ("127.0.0.1", 7860)

    monkeypatch.setenv("GRADIO_SERVER_NAME", "192.0.2.10")
    monkeypatch.setenv("GRADIO_SERVER_PORT", "7861")
    monkeypatch.setenv("PORT", "10000")
    assert _resolve_server_binding() == ("192.0.2.10", 10000)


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


def test_portal_api_client_handles_cold_start_http_error() -> None:
    """Verify connection/timeout failures return clean HTTP 503 with cold-start hint."""

    def _fail_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("simulated Render cold start", request=request)

    client = PortalAPIClient(
        base_url="https://reconciler.test",
        transport=httpx.MockTransport(_fail_handler),
    )
    code, body = client.get_health()
    assert code == 503
    assert "cold start" in str(body.get("detail", "")).lower()


def test_render_blueprint_enforces_secret_isolation_and_dry_run() -> None:
    """Verify render.yaml isolates signing secrets to API and locks dry_run_adapter."""
    blueprint = Path("render.yaml").read_text(encoding="utf-8")
    api_marker = "name: trade-doc-reconciler-api"
    portal_marker = "name: trade-doc-reconciler-portal"
    assert api_marker in blueprint
    assert portal_marker in blueprint

    api_section, portal_section = blueprint.split(portal_marker, maxsplit=1)
    assert "RECONCILER_JWT_SECRET" in api_section
    assert "AUDIT_HMAC_KEY" in api_section
    assert "value: dry_run_adapter" in api_section
    assert "SANDBOX_OPERATOR_JWT" not in api_section
    assert "SANDBOX_APPROVER_JWT" not in api_section

    assert "dockerfilePath: ./Dockerfile.portal" in portal_section
    assert "SANDBOX_OPERATOR_JWT" in portal_section
    assert "SANDBOX_APPROVER_JWT" in portal_section
    assert "PORTAL_API_TIMEOUT_SECONDS" in portal_section
    assert "RECONCILER_JWT_SECRET" not in portal_section
    assert "AUDIT_HMAC_KEY" not in portal_section

    for dockerfile_name in ("Dockerfile", "Dockerfile.portal"):
        df_text = Path(dockerfile_name).read_text(encoding="utf-8")
        assert "USER appuser" in df_text
        assert "exec uv run --no-sync" in df_text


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
