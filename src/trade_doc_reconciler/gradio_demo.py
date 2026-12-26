"""Thin, import-safe Gradio Blocks client portal for trade-doc-reconciler.

Talks exclusively to the Bearer-authenticated FastAPI Governance API with zero
gatekeeper bypasses. Supports optional server-side sandbox JWT env fallbacks
(SANDBOX_OPERATOR_JWT / SANDBOX_APPROVER_JWT) so public Render demos stay
one-click without exposing raw tokens in browser HTML.
"""

from __future__ import annotations

import importlib
import json
import logging
import os
import secrets
from typing import Any

from trade_doc_reconciler import API_VERSION
from trade_doc_reconciler.portal_presets import PortalAPIClient, build_demo_presets

logger = logging.getLogger(__name__)
UI_VERSION = API_VERSION


def _resolve_bearer_token(explicit_token: str, fallback_env: str) -> str:
    """Prefer caller-supplied JWT; fall back to server-side sandbox env var only."""
    cleaned = explicit_token.strip()
    if cleaned:
        return cleaned
    return os.getenv(fallback_env, "").strip()


def _resolve_timeout_seconds() -> float:
    raw = os.getenv("PORTAL_API_TIMEOUT_SECONDS", "15.0").strip()
    try:
        parsed = float(raw)
        return parsed if parsed > 0 else 15.0
    except ValueError:
        return 15.0


def _sandbox_tokens_configured() -> bool:
    return bool(
        os.getenv("SANDBOX_OPERATOR_JWT", "").strip()
        and os.getenv("SANDBOX_APPROVER_JWT", "").strip()
    )


def _resolve_server_binding() -> tuple[str, int]:
    host = os.getenv("GRADIO_SERVER_NAME", "127.0.0.1").strip() or "127.0.0.1"
    raw_port = (os.getenv("PORT") or os.getenv("GRADIO_SERVER_PORT") or "7860").strip()
    return host, int(raw_port)


def _load_preset_json(preset_name: str) -> str:
    presets = build_demo_presets()
    packet = presets.get(preset_name, next(iter(presets.values())))
    return json.dumps(packet, indent=2)


def _randomize_packet_ids(packet_json: str) -> str:
    """Assign fresh run/PO/invoice/BL IDs so consecutive sandbox visitors match cleanly."""
    try:
        packet = json.loads(packet_json)
        if not isinstance(packet, dict):
            return packet_json
    except ValueError:
        return packet_json

    suffix = secrets.token_hex(3).upper()
    base_run = str(packet.get("run_id", "demo_run")).split("_S")[0]
    packet["run_id"] = f"{base_run}_S{suffix}"

    new_po = f"PO-DEMO-{suffix}"
    po = packet.get("purchase_order")
    if isinstance(po, dict):
        po["po_number"] = new_po

    inv = packet.get("commercial_invoice")
    if isinstance(inv, dict):
        inv["invoice_number"] = f"INV-DEMO-{suffix}"
        inv["po_number"] = new_po

    bls = packet.get("bills_of_lading")
    if isinstance(bls, list):
        for idx, bl in enumerate(bls, start=1):
            if isinstance(bl, dict):
                bl["po_number"] = new_po
                bl["bl_number"] = f"BL-DEMO-{suffix}-{idx}"

    return json.dumps(packet, indent=2)


def _format_response(status_code: int, payload: dict[str, Any]) -> str:
    return json.dumps({"http_status": status_code, "response": payload}, indent=2)


def _run_reconcile(
    api_base_url: str,
    operator_token: str,
    packet_json: str,
) -> tuple[str, str, str, str, str, str, str]:
    try:
        packet = json.loads(packet_json)
        if not isinstance(packet, dict):
            raise ValueError("Packet JSON must be an object.")
    except Exception as exc:
        err = json.dumps({"error": f"Invalid JSON payload: {exc}"}, indent=2)
        return ("INVALID_JSON", "", "", "", "", err, "{}")

    token = _resolve_bearer_token(operator_token, "SANDBOX_OPERATOR_JWT")
    client = PortalAPIClient(
        base_url=api_base_url,
        timeout_seconds=_resolve_timeout_seconds(),
    )
    code, data = client.reconcile(bearer_token=token, packet=packet)
    if code != 200 or "report" not in data:
        return (
            f"HTTP_{code}",
            "",
            "",
            "",
            "",
            _format_response(code, data),
            "{}",
        )

    report: dict[str, Any] = data["report"]
    span: dict[str, Any] = data.get("telemetry_span", {})
    status_label = (
        f"MATCHED ({report.get('recommended_action')})"
        if report.get("matched")
        else f"BLOCKED / DISPUTE ({report.get('recommended_action')})"
    )
    return (
        status_label,
        str(report.get("run_id", "")),
        str(report.get("invoice_number", "")),
        str(report.get("po_number", "")),
        str(report.get("report_sha256", "")),
        json.dumps(report, indent=2),
        json.dumps(span, indent=2),
    )


def _run_action(
    api_base_url: str,
    operator_token: str,
    action_type: str,
    run_id: str,
    invoice_number: str,
    po_number: str,
    report_sha256: str,
    amount_usd: str,
    rationale: str,
    checkpoint_id: str,
) -> tuple[str, str]:
    payload: dict[str, Any] = {
        "run_id": run_id.strip(),
        "invoice_number": invoice_number.strip(),
        "po_number": po_number.strip(),
        "report_sha256": report_sha256.strip(),
        "amount_usd": amount_usd.strip(),
        "rationale": rationale.strip(),
    }
    if checkpoint_id.strip():
        payload["checkpoint_id"] = checkpoint_id.strip()

    token = _resolve_bearer_token(operator_token, "SANDBOX_OPERATOR_JWT")
    client = PortalAPIClient(
        base_url=api_base_url,
        timeout_seconds=_resolve_timeout_seconds(),
    )
    code, data = client.submit_action(
        bearer_token=token,
        action_type=action_type,
        payload=payload,
    )
    staged_chk = str(data.get("checkpoint_id", checkpoint_id.strip()))
    return staged_chk, _format_response(code, data)


def _run_hitl_resolve(
    api_base_url: str,
    approver_token: str,
    checkpoint_id: str,
    decision: str,
    review_note: str,
) -> str:
    if not checkpoint_id.strip():
        return json.dumps({"error": "checkpoint_id is required."}, indent=2)
    token = _resolve_bearer_token(approver_token, "SANDBOX_APPROVER_JWT")
    client = PortalAPIClient(
        base_url=api_base_url,
        timeout_seconds=_resolve_timeout_seconds(),
    )
    code, data = client.resolve_hitl(
        bearer_token=token,
        checkpoint_id=checkpoint_id.strip(),
        approve=(decision == "Approve"),
        review_note=review_note.strip(),
    )
    return _format_response(code, data)


def _run_kpis(api_base_url: str, operator_token: str) -> str:
    token = _resolve_bearer_token(operator_token, "SANDBOX_OPERATOR_JWT")
    client = PortalAPIClient(
        base_url=api_base_url,
        timeout_seconds=_resolve_timeout_seconds(),
    )
    code, data = client.get_metrics_summary(bearer_token=token)
    return _format_response(code, data)


def _run_anchor(api_base_url: str) -> str:
    client = PortalAPIClient(
        base_url=api_base_url,
        timeout_seconds=_resolve_timeout_seconds(),
    )
    code, data = client.get_audit_anchor()
    return _format_response(code, data)


def _run_health(api_base_url: str) -> str:
    client = PortalAPIClient(
        base_url=api_base_url,
        timeout_seconds=_resolve_timeout_seconds(),
    )
    code, data = client.get_health()
    return _format_response(code, data)


def build_gradio_app(default_api_url: str | None = None) -> Any:
    """Lazily construct the stateless Gradio Blocks UI without side effects."""
    try:
        gr: Any = importlib.import_module("gradio")
    except ModuleNotFoundError as exc:
        logger.debug("Optional dependency gradio is not installed: %s", exc)
        raise RuntimeError(
            "Gradio is not installed. Run `uv sync --extra ui` to launch the UI portal."
        ) from exc

    api_url = default_api_url or os.getenv("RECONCILER_API_URL", "http://127.0.0.1:8000")
    presets = build_demo_presets()
    preset_names = list(presets.keys())
    initial_packet = json.dumps(presets[preset_names[0]], indent=2)
    sandbox_banner = (
        "**Sandbox Auth Mode:** Active (leave JWT boxes blank to use server-side "
        "sandbox roles, or paste a custom JWT to test RBAC overrides)."
        if _sandbox_tokens_configured()
        else "**Auth Mode:** Manual JWT (paste scoped Operator & Approver JWTs below)."
    )

    with gr.Blocks(title=f"trade-doc-reconciler v{UI_VERSION}") as demo:
        gr.Markdown(
            f"# trade-doc-reconciler v{UI_VERSION} — Zero-Trust 3-Way Match Portal\n"
            "Stateless client portal talking strictly to the JWT-authenticated Governance API "
            "(Shadow-Pilot `dry_run_adapter` safe).\n\n"
            f"{sandbox_banner}"
        )
        with gr.Row():
            api_base_input = gr.Textbox(label="Governance API Base URL", value=api_url)
            operator_jwt = gr.Textbox(
                label="Operator Bearer JWT (optional in Sandbox Mode)",
                type="password",
                placeholder="Leave blank for server-side sandbox operator, or paste custom JWT",
            )
            approver_jwt = gr.Textbox(
                label="Approver Bearer JWT (optional in Sandbox Mode)",
                type="password",
                placeholder="Leave blank for server-side sandbox approver, or paste custom JWT",
            )

        with gr.Tabs():
            with gr.Tab("1. 3-Way Reconciliation"):
                with gr.Row():
                    preset_dropdown = gr.Dropdown(
                        choices=preset_names,
                        value=preset_names[0],
                        label="Demo Scenario Preset",
                    )
                    randomize_btn = gr.Button("Randomize Demo IDs")
                    reconcile_btn = gr.Button("Run 3-Way Match", variant="primary")
                packet_editor = gr.Code(
                    value=initial_packet,
                    language="json",
                    label="3-Way Trade Packet JSON (PO + Invoice + 1+ B/Ls)",
                )
                status_box = gr.Textbox(label="Reconciliation Verdict", interactive=False)
                with gr.Row():
                    report_output = gr.Code(language="json", label="ReconciliationReport")
                    span_output = gr.Code(
                        language="json",
                        label="OpenTelemetry GenAI TelemetrySpan",
                    )

            with gr.Tab("2. Stage & Execute ERP / Dispute Action"):
                action_type = gr.Radio(
                    choices=["erp-payment", "dispute"],
                    value="erp-payment",
                    label="Destructive Action Target",
                )
                with gr.Row():
                    act_run_id = gr.Textbox(label="run_id", value="demo_clean_001")
                    act_invoice = gr.Textbox(label="invoice_number", value="INV-2026-101")
                    act_po = gr.Textbox(label="po_number", value="PO-2026-101")
                with gr.Row():
                    act_sha = gr.Textbox(label="Verified report_sha256")
                    act_amount = gr.Textbox(label="amount_usd", value="90000.00")
                act_rationale = gr.Textbox(
                    label="Action Rationale",
                    value="Verified 3-way match; stage for finance controller approval.",
                )
                act_chk_id = gr.Textbox(
                    label=(
                        "checkpoint_id (leave blank to stage; "
                        "fill after HITL approval to execute)"
                    )
                )
                action_btn = gr.Button("Submit Trajectory-Verified Action", variant="primary")
                action_output = gr.Code(language="json", label="Gatekeeper / Dispatch Response")

            with gr.Tab("3. HITL Approval Gate"):
                with gr.Row():
                    hitl_chk_id = gr.Textbox(label="Pending checkpoint_id (chk_...)")
                    hitl_decision = gr.Radio(
                        choices=["Approve", "Reject"],
                        value="Approve",
                        label="Controller Decision",
                    )
                hitl_note = gr.Textbox(
                    label="Review Note",
                    value="Verified against original B/L and PO.",
                )
                hitl_btn = gr.Button("Resolve HITL Checkpoint", variant="primary")
                hitl_output = gr.Code(language="json", label="HITL Resolution Record")

            with gr.Tab("4. Executive KPIs & Audit Anchor"):
                with gr.Row():
                    kpi_btn = gr.Button("Refresh Tenant KPIs (/metrics/summary)")
                    anchor_btn = gr.Button("Verify HMAC Audit Anchor (/audit/anchor)")
                    health_btn = gr.Button("Check Live /health Flags")
                ops_output = gr.Code(language="json", label="Governance Telemetry Output")

        preset_dropdown.change(
            fn=_load_preset_json,
            inputs=[preset_dropdown],
            outputs=[packet_editor],
        )
        randomize_btn.click(
            fn=_randomize_packet_ids,
            inputs=[packet_editor],
            outputs=[packet_editor],
        )
        reconcile_btn.click(
            fn=_run_reconcile,
            inputs=[api_base_input, operator_jwt, packet_editor],
            outputs=[
                status_box,
                act_run_id,
                act_invoice,
                act_po,
                act_sha,
                report_output,
                span_output,
            ],
        )
        action_btn.click(
            fn=_run_action,
            inputs=[
                api_base_input,
                operator_jwt,
                action_type,
                act_run_id,
                act_invoice,
                act_po,
                act_sha,
                act_amount,
                act_rationale,
                act_chk_id,
            ],
            outputs=[hitl_chk_id, action_output],
        )
        hitl_btn.click(
            fn=_run_hitl_resolve,
            inputs=[
                api_base_input,
                approver_jwt,
                hitl_chk_id,
                hitl_decision,
                hitl_note,
            ],
            outputs=[hitl_output],
        )
        kpi_btn.click(
            fn=_run_kpis,
            inputs=[api_base_input, operator_jwt],
            outputs=[ops_output],
        )
        anchor_btn.click(
            fn=_run_anchor,
            inputs=[api_base_input],
            outputs=[ops_output],
        )
        health_btn.click(
            fn=_run_health,
            inputs=[api_base_input],
            outputs=[ops_output],
        )

    return demo


def main() -> None:
    app = build_gradio_app()
    host, port = _resolve_server_binding()
    app.launch(server_name=host, server_port=port)


if __name__ == "__main__":
    main()
