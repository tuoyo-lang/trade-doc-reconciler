"""Stateless FastAPI control plane for trade-doc-reconciler."""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from pydantic import Field

from trade_doc_reconciler.audit_logger import HashChainedAuditLogger
from trade_doc_reconciler.checkpoints import (
    CheckpointConflictError,
    CheckpointExpiredError,
    CheckpointNotFoundError,
    CheckpointPermissionError,
    CheckpointTamperError,
    HITLCheckpointStore,
    InvoiceReplayGuardStore,
)
from trade_doc_reconciler.contracts import (
    AgentRuntimePolicy,
    CallerClaims,
    ExecutionAdapterMode,
    ReconcilerConfig,
    ReconciliationReport,
    ReconciliationRequest,
    StrictBaseModel,
    TelemetrySpan,
    TenantReconciliationPolicy,
    ToolCallRequest,
    ToolSpec,
)
from trade_doc_reconciler.gatekeeper import (
    ActionExecutionAdapter,
    DryRunExecutionAdapter,
    MCPGatewayExecutionAdapter,
    ToolGatekeeper,
)
from trade_doc_reconciler.reconciler import TradeDocReconciler
from trade_doc_reconciler.security import (
    AuthError,
    HeaderInjectionError,
    JWTAuthVerifier,
    ScopeDeniedError,
    enforce_scope,
    validate_header_value,
)


def default_tool_registry() -> dict[str, ToolSpec]:
    """Pinned trade-doc tool registry with SHA-256 description integrity."""
    specs = [
        ToolSpec(
            name="reconcile_trade_packet",
            access_tier="read",
            requires_hitl=False,
            required_scope="tradedoc:reconcile",
            description=(
                "Run deterministic 3-way reconciliation across PO, Invoice, and B/L."
            ),
        ),
        ToolSpec(
            name="post_erp_payment_approval",
            access_tier="destructive",
            requires_hitl=True,
            required_scope="tradedoc:post_erp",
            mcp_server_pin="mcp_erp_gateway",
            description="Post a verified, HITL-approved invoice to the ERP payment queue.",
        ),
        ToolSpec(
            name="send_discrepancy_dispute",
            access_tier="destructive",
            requires_hitl=True,
            required_scope="tradedoc:dispute",
            mcp_server_pin="mcp_comms_gateway",
            description="Dispatch a formal HITL-approved discrepancy dispute to supplier.",
        ),
    ]
    return {spec.name: spec for spec in specs}


def default_tenant_policies() -> dict[str, TenantReconciliationPolicy]:
    """Default per-tenant trade reconciliation policy registry."""
    return {
        "tenant_default": TenantReconciliationPolicy(tenant_id="tenant_default"),
    }


class ActionDispatchPayload(StrictBaseModel):
    """Request body for POST /actions/erp-payment and POST /actions/dispute."""

    run_id: str = Field(min_length=1, max_length=64)
    invoice_number: str = Field(min_length=2, max_length=64)
    po_number: str = Field(min_length=2, max_length=64)
    report_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    amount_usd: str = Field(min_length=1, max_length=32)
    rationale: str = Field(min_length=3, max_length=500)
    checkpoint_id: str | None = Field(default=None, pattern=r"^chk_[a-f0-9]{24}$")


class HITLResolvePayload(StrictBaseModel):
    """Request body for POST /hitl/{checkpoint_id}/resolve."""

    approve: bool
    review_note: str = Field(default="", max_length=300)


@dataclass
class ControlPlaneState:
    """In-process container holding all initialized trade-doc control-plane components."""

    config: ReconcilerConfig
    jwt_verifier: JWTAuthVerifier
    audit_logger: HashChainedAuditLogger
    hitl_store: HITLCheckpointStore
    replay_guard: InvoiceReplayGuardStore
    gatekeeper: ToolGatekeeper
    reconciler: TradeDocReconciler
    policies: dict[str, TenantReconciliationPolicy]
    execution_adapter: ActionExecutionAdapter
    reports: list[ReconciliationReport] = field(default_factory=list)
    spans: list[TelemetrySpan] = field(default_factory=list)
    metrics_lock: threading.Lock = field(default_factory=threading.Lock)


def _load_config_from_env() -> ReconcilerConfig:
    raw_origins = os.getenv(
        "ALLOWED_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000",
    )
    origins = tuple(o.strip() for o in raw_origins.split(",") if o.strip())
    adapter_raw = os.getenv("EXECUTION_ADAPTER", "dry_run_adapter").strip()
    adapter_mode: ExecutionAdapterMode = (
        "mcp_gateway_adapter" if adapter_raw == "mcp_gateway_adapter" else "dry_run_adapter"
    )
    return ReconcilerConfig(
        reconciler_audience=os.getenv(
            "RECONCILER_AUDIENCE",
            "https://trade-doc-reconciler.local",
        ),
        allowed_origins=origins,
        dry_run_mode=os.getenv("DRY_RUN_MODE", "false").lower() == "true",
        kill_switch_active=os.getenv("KILL_SWITCH_ACTIVE", "false").lower() == "true",
        execution_adapter=adapter_mode,
        hitl_ttl_seconds=int(os.getenv("HITL_TTL_SECONDS", "900")),
        max_payload_bytes=int(os.getenv("MAX_PAYLOAD_BYTES", "524288")),
        upstream_timeout_seconds=float(os.getenv("UPSTREAM_TIMEOUT_SECONDS", "15.0")),
        mcp_gateway_url=os.getenv("MCP_GATEWAY_URL", "http://127.0.0.1:8001"),
        evalops_router_url=os.getenv("EVALOPS_ROUTER_URL", "http://127.0.0.1:8002"),
        cf_account_id=os.getenv("CF_ACCOUNT_ID") or None,
        cf_gateway_id=os.getenv("CF_GATEWAY_ID") or None,
    )


def create_app(
    *,
    config: ReconcilerConfig | None = None,
    db_path: str | Path | None = None,
    jwt_secret: str | None = None,
    audit_hmac_key: str | None = None,
    policies: dict[str, TenantReconciliationPolicy] | None = None,
    execution_adapter: ActionExecutionAdapter | None = None,
) -> FastAPI:
    """Factory creating the zero-trust trade-doc-reconciler FastAPI application."""
    cfg = config or _load_config_from_env()
    resolved_db = Path(
        db_path or os.getenv("RECONCILER_DB_PATH", "data/trade_doc_reconciler.db")
    )
    resolved_jwt = jwt_secret or os.getenv(
        "RECONCILER_JWT_SECRET",
        "local-dev-reconciler-jwt-secret-32b!",
    )
    resolved_hmac = audit_hmac_key or os.getenv("AUDIT_HMAC_KEY") or None

    verifier = JWTAuthVerifier(
        secret_key=resolved_jwt,
        expected_audience=cfg.reconciler_audience,
    )
    audit = HashChainedAuditLogger(resolved_db, hmac_key=resolved_hmac)
    hitl = HITLCheckpointStore(resolved_db, default_ttl_seconds=cfg.hitl_ttl_seconds)
    replay_guard = InvoiceReplayGuardStore(resolved_db)
    gatekeeper = ToolGatekeeper(
        config=cfg,
        tool_registry=default_tool_registry(),
        audit_logger=audit,
        hitl_store=hitl,
        replay_guard=replay_guard,
    )
    reconciler = TradeDocReconciler(
        audit_logger=audit,
        replay_guard=replay_guard,
    )

    adapter: ActionExecutionAdapter
    if execution_adapter is not None:
        adapter = execution_adapter
    elif cfg.execution_adapter == "mcp_gateway_adapter":
        adapter = MCPGatewayExecutionAdapter(
            gateway_url=cfg.mcp_gateway_url,
            timeout_seconds=cfg.upstream_timeout_seconds,
        )
    else:
        adapter = DryRunExecutionAdapter()

    state = ControlPlaneState(
        config=cfg,
        jwt_verifier=verifier,
        audit_logger=audit,
        hitl_store=hitl,
        replay_guard=replay_guard,
        gatekeeper=gatekeeper,
        reconciler=reconciler,
        policies=dict(policies) if policies is not None else default_tenant_policies(),
        execution_adapter=adapter,
    )

    app = FastAPI(title="trade-doc-reconciler", version=cfg.api_version)
    app.state.control_plane = state

    @app.middleware("http")
    async def perimeter_guard(request: Request, call_next: Any) -> Any:
        origin = request.headers.get("origin")
        if origin is not None:
            try:
                validate_header_value("Origin", origin)
            except HeaderInjectionError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            if origin not in cfg.allowed_origins:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Origin not in allowlist.",
                )

        content_length = request.headers.get("content-length")
        if content_length is not None and content_length.isdigit():
            if int(content_length) > cfg.max_payload_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="Payload exceeds max_payload_bytes limit.",
                )

        return await call_next(request)

    def get_caller(authorization: str | None = Header(default=None)) -> CallerClaims:
        try:
            return state.jwt_verifier.verify_authorization_header(authorization)
        except HeaderInjectionError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    def _handle_destructive_action(
        *,
        tool_name: str,
        required_scope: str,
        body: ActionDispatchPayload,
        claims: CallerClaims,
    ) -> dict[str, Any]:
        try:
            enforce_scope(claims, required_scope)
        except ScopeDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        action_args: dict[str, Any] = {
            "invoice_number": body.invoice_number,
            "po_number": body.po_number,
            "report_sha256": body.report_sha256,
            "amount_usd": body.amount_usd,
        }

        if body.checkpoint_id is not None:
            if state.config.kill_switch_active:
                raise HTTPException(
                    status_code=403,
                    detail="Emergency kill switch active: execution halted.",
                )
            try:
                chk = state.hitl_store.consume_for_execution(
                    checkpoint_id=body.checkpoint_id,
                    caller=claims,
                    arguments=action_args,
                )
            except CheckpointNotFoundError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            except CheckpointPermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except CheckpointExpiredError as exc:
                raise HTTPException(status_code=410, detail=str(exc)) from exc
            except (CheckpointConflictError, CheckpointTamperError) as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc

            try:
                dispatch_result = state.execution_adapter.dispatch_action(
                    tool_name=tool_name,
                    arguments=action_args,
                    idempotency_key=chk.checkpoint_id,
                )
            except Exception as exc:
                state.audit_logger.append(
                    run_id=body.run_id,
                    tenant_id=claims.tenant_id,
                    agent_id="action_dispatcher",
                    actor_sub=claims.sub,
                    event_type="ACTION_EXECUTION_FAILED",
                    payload={
                        "checkpoint_id": chk.checkpoint_id,
                        "tool_name": tool_name,
                        "error": str(exc),
                    },
                )
                raise HTTPException(status_code=502, detail="Downstream dispatch failed.") from exc

            state.audit_logger.append(
                run_id=body.run_id,
                tenant_id=claims.tenant_id,
                agent_id="action_dispatcher",
                actor_sub=claims.sub,
                event_type="ACTION_EXECUTED",
                payload={
                    "checkpoint_id": chk.checkpoint_id,
                    "tool_name": tool_name,
                    "adapter": state.execution_adapter.adapter_name,
                },
            )
            return {
                "status": "executed",
                "checkpoint_id": chk.checkpoint_id,
                "adapter": state.execution_adapter.adapter_name,
                "result": dispatch_result,
            }

        agent_policy = AgentRuntimePolicy(
            agent_id="trade_action_stager",
            read_only=claims.role == "viewer",
            allowed_tools=frozenset({tool_name}),
        )
        gate = state.gatekeeper.evaluate(
            req=ToolCallRequest(
                run_id=body.run_id,
                step_index=2,
                agent_id="trade_action_stager",
                requester_id=claims.sub,
                tool_name=tool_name,
                arguments=action_args,
                rationale=body.rationale,
            ),
            claims=claims,
            agent_policy=agent_policy,
        )
        if gate.decision == "deny":
            raise HTTPException(status_code=403, detail=gate.reason)
        return {
            "status": "pending_approval",
            "checkpoint_id": gate.staging_id,
            "policy_rule": gate.policy_rule,
        }

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": cfg.api_version,
            "dry_run_mode": cfg.dry_run_mode,
            "kill_switch_active": cfg.kill_switch_active,
            "execution_adapter": state.execution_adapter.adapter_name,
            "hmac_keyed_audit": state.audit_logger.hash_algorithm == "HMAC-SHA256",
        }

    @app.get("/audit/anchor")
    def audit_anchor() -> dict[str, Any]:
        return state.audit_logger.get_anchor().model_dump()

    @app.get("/metrics/summary")
    def metrics_summary(claims: CallerClaims = Depends(get_caller)) -> dict[str, Any]:  # noqa: B008
        with state.metrics_lock:
            tenant_reports = [r for r in state.reports if r.tenant_id == claims.tenant_id]
        total = len(tenant_reports)
        matched = sum(1 for r in tenant_reports if r.matched)
        quarantined = sum(
            1 for r in tenant_reports if r.recommended_action == "quarantine_blocked"
        )
        disputed = sum(
            1 for r in tenant_reports if r.recommended_action == "stage_discrepancy_dispute"
        )
        total_value = sum((r.invoice_total_usd for r in tenant_reports), Decimal("0"))
        total_variance = sum((abs(r.variance_usd) for r in tenant_reports), Decimal("0"))
        return {
            "tenant_id": claims.tenant_id,
            "total_packets": total,
            "matched_packets": matched,
            "disputed_packets": disputed,
            "quarantined_packets": quarantined,
            "match_rate": round(matched / total, 4) if total else 0.0,
            "total_reconciled_usd": str(total_value.quantize(Decimal("0.01"))),
            "total_variance_usd": str(total_variance.quantize(Decimal("0.01"))),
        }

    @app.post("/reconcile")
    def reconcile_packet(
        req: ReconciliationRequest,
        claims: CallerClaims = Depends(get_caller),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            enforce_scope(claims, "tradedoc:reconcile")
        except ScopeDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        if req.purchase_order.tenant_id != claims.tenant_id:
            raise HTTPException(
                status_code=403,
                detail="Cross-tenant reconciliation denied.",
            )

        policy = state.policies.get(claims.tenant_id)
        if policy is None:
            raise HTTPException(
                status_code=404,
                detail=f"No reconciliation policy found for tenant '{claims.tenant_id}'.",
            )

        report, span = state.reconciler.reconcile(
            req=req,
            policy=policy,
            actor_sub=claims.sub,
        )
        with state.metrics_lock:
            state.reports.append(report)
            state.spans.append(span)

        return {
            "report": report.model_dump(mode="json"),
            "telemetry_span": span.to_otel_attributes(),
        }

    @app.post("/actions/erp-payment")
    def stage_or_execute_erp_payment(
        body: ActionDispatchPayload,
        claims: CallerClaims = Depends(get_caller),  # noqa: B008
    ) -> dict[str, Any]:
        return _handle_destructive_action(
            tool_name="post_erp_payment_approval",
            required_scope="tradedoc:post_erp",
            body=body,
            claims=claims,
        )

    @app.post("/actions/dispute")
    def stage_or_execute_dispute(
        body: ActionDispatchPayload,
        claims: CallerClaims = Depends(get_caller),  # noqa: B008
    ) -> dict[str, Any]:
        return _handle_destructive_action(
            tool_name="send_discrepancy_dispute",
            required_scope="tradedoc:dispute",
            body=body,
            claims=claims,
        )

    @app.post("/hitl/{checkpoint_id}/resolve")
    def resolve_hitl(
        checkpoint_id: str,
        body: HITLResolvePayload,
        claims: CallerClaims = Depends(get_caller),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            chk = state.hitl_store.resolve(
                checkpoint_id=checkpoint_id,
                reviewer=claims,
                approve=body.approve,
                review_note=body.review_note,
            )
        except CheckpointNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except CheckpointPermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except CheckpointExpiredError as exc:
            raise HTTPException(status_code=410, detail=str(exc)) from exc
        except CheckpointConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        state.audit_logger.append(
            run_id=chk.run_id,
            tenant_id=chk.tenant_id,
            agent_id=chk.agent_id,
            actor_sub=claims.sub,
            event_type="HITL_RESOLVED",
            payload={
                "checkpoint_id": chk.checkpoint_id,
                "status": chk.status,
                "review_note": body.review_note,
            },
        )
        return chk.model_dump()

    return app
