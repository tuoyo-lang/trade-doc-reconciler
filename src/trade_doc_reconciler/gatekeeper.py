"""Deterministic ToolGatekeeper, trajectory guard, Shadow-Pilot & BYOK/MCP adapters."""

from __future__ import annotations

import threading
from typing import Any, Protocol

import httpx

from trade_doc_reconciler.audit_logger import HashChainedAuditLogger
from trade_doc_reconciler.checkpoints import HITLCheckpointStore, InvoiceReplayGuardStore
from trade_doc_reconciler.contracts import (
    AgentRuntimePolicy,
    CallerClaims,
    GateResult,
    ReconcilerConfig,
    SecretContext,
    ToolCallRequest,
    ToolSpec,
    compute_canonical_args_hash,
)
from trade_doc_reconciler.security import (
    ScopeDeniedError,
    StaticInjectionFirewall,
    enforce_scope,
)


class RuntimeBudgetTracker:
    """Deterministic step, repeated-call loop, token, and USD cost guard."""

    def __init__(self, policy: AgentRuntimePolicy) -> None:
        self.policy = policy
        self._lock = threading.Lock()
        self.steps_used = 0
        self.tokens_used = 0
        self.cost_usd = 0.0
        self._call_counts: dict[str, int] = {}

    def check_and_record_call(self, *, tool_name: str, arguments: dict[str, Any]) -> str | None:
        """Return a violation code if step or loop budgets are exceeded, else None."""
        sig = f"{tool_name}:{compute_canonical_args_hash(arguments)}"
        with self._lock:
            if self.steps_used >= self.policy.max_steps:
                return "MAX_STEPS_EXCEEDED"
            next_repeat = self._call_counts.get(sig, 0) + 1
            if next_repeat > self.policy.max_repeated_calls:
                return "REPEATED_CALL_LOOP"
            self.steps_used += 1
            self._call_counts[sig] = next_repeat
            return None

    def record_usage(self, *, tokens: int, cost_usd: float) -> str | None:
        with self._lock:
            self.tokens_used += tokens
            self.cost_usd += cost_usd
            if self.tokens_used > self.policy.max_tokens:
                return "MAX_TOKENS_EXCEEDED"
            if self.cost_usd > self.policy.max_cost_usd:
                return "MAX_COST_EXCEEDED"
            return None


class ToolGatekeeper:
    """Policy-outside-prompts gatekeeper enforcing RBAC, pinning, trajectory & HITL."""

    def __init__(
        self,
        *,
        config: ReconcilerConfig,
        tool_registry: dict[str, ToolSpec],
        audit_logger: HashChainedAuditLogger,
        hitl_store: HITLCheckpointStore,
        replay_guard: InvoiceReplayGuardStore,
        firewall: StaticInjectionFirewall | None = None,
    ) -> None:
        self.config = config
        self.tool_registry = dict(tool_registry)
        self.audit_logger = audit_logger
        self.hitl_store = hitl_store
        self.replay_guard = replay_guard
        self.firewall = firewall or StaticInjectionFirewall()

    def _deny(
        self,
        *,
        req: ToolCallRequest,
        claims: CallerClaims,
        policy_rule: str,
        reason: str,
        event_type: str = "TOOL_CALL_DENIED",
    ) -> GateResult:
        seq_id, entry_hash = self.audit_logger.append(
            run_id=req.run_id,
            tenant_id=claims.tenant_id,
            agent_id=req.agent_id,
            actor_sub=claims.sub,
            event_type=event_type,
            payload={
                "tool_name": req.tool_name,
                "policy_rule": policy_rule,
                "reason": reason,
            },
        )
        return GateResult(
            decision="deny",
            policy_rule=policy_rule,
            reason=reason,
            audit_sequence_id=seq_id,
            audit_hash=entry_hash,
        )

    def evaluate(
        self,
        *,
        req: ToolCallRequest,
        claims: CallerClaims,
        agent_policy: AgentRuntimePolicy,
        budget: RuntimeBudgetTracker | None = None,
        live_description: str | None = None,
    ) -> GateResult:
        """Evaluate a trade-doc tool call deterministically before execution."""
        spec = self.tool_registry.get(req.tool_name)
        if spec is None:
            return self._deny(
                req=req,
                claims=claims,
                policy_rule="UNREGISTERED_TOOL",
                reason=f"Tool '{req.tool_name}' is not registered.",
            )

        if live_description is not None and not spec.verify_description_hash(live_description):
            return self._deny(
                req=req,
                claims=claims,
                policy_rule="TOOL_PIN_MISMATCH",
                reason=f"Tool '{req.tool_name}' description hash mismatch (possible rug pull).",
            )

        try:
            enforce_scope(claims, spec.required_scope)
        except ScopeDeniedError as exc:
            return self._deny(
                req=req,
                claims=claims,
                policy_rule="SCOPE_DENIED",
                reason=str(exc),
                event_type="TOOL_CALL_RBAC_DENIED",
            )

        if req.tool_name not in agent_policy.allowed_tools:
            return self._deny(
                req=req,
                claims=claims,
                policy_rule="AGENT_RBAC_DENIED",
                reason=f"Agent '{agent_policy.agent_id}' is not allowed to call '{req.tool_name}'.",
                event_type="TOOL_CALL_RBAC_DENIED",
            )

        if agent_policy.read_only and spec.access_tier in {"write", "destructive"}:
            return self._deny(
                req=req,
                claims=claims,
                policy_rule="READ_ONLY_BOUNDARY",
                reason=f"Read-only agent cannot invoke {spec.access_tier} tool '{req.tool_name}'.",
                event_type="TOOL_CALL_RBAC_DENIED",
            )

        if self.config.kill_switch_active and spec.access_tier in {"write", "destructive"}:
            return self._deny(
                req=req,
                claims=claims,
                policy_rule="EMERGENCY_KILL_SWITCH",
                reason="Emergency kill switch active: write/destructive actions halted.",
            )

        matched_rules = self.firewall.scan_payload(req.arguments)
        if matched_rules:
            return self._deny(
                req=req,
                claims=claims,
                policy_rule="STATIC_INJECTION_FIREWALL",
                reason=f"Blocked adversarial payload rules: {', '.join(matched_rules)}.",
            )

        if budget is not None:
            violation = budget.check_and_record_call(
                tool_name=req.tool_name,
                arguments=req.arguments,
            )
            if violation is not None:
                return self._deny(
                    req=req,
                    claims=claims,
                    policy_rule=violation,
                    reason=f"Deterministic runtime budget exceeded: {violation}.",
                )

        # Mandatory trajectory ordering: write actions require a verified report in the same run
        if req.tool_name in {"post_erp_payment_approval", "send_discrepancy_dispute"}:
            report_sha = str(req.arguments.get("report_sha256", ""))
            require_matched = req.tool_name == "post_erp_payment_approval"
            if not report_sha or not self.replay_guard.verify_report_for_action(
                run_id=req.run_id,
                tenant_id=claims.tenant_id,
                report_sha256=report_sha,
                require_matched=require_matched,
            ):
                return self._deny(
                    req=req,
                    claims=claims,
                    policy_rule="TRAJECTORY_ORDER_VIOLATION",
                    reason=(
                        f"Tool '{req.tool_name}' requires a verified "
                        f"{'matched ' if require_matched else ''}reconciliation report "
                        "from the same run."
                    ),
                )

        if self.config.dry_run_mode and spec.access_tier in {"write", "destructive"}:
            seq_id, entry_hash = self.audit_logger.append(
                run_id=req.run_id,
                tenant_id=claims.tenant_id,
                agent_id=req.agent_id,
                actor_sub=claims.sub,
                event_type="DRY_RUN_SIMULATED",
                payload={"tool_name": req.tool_name, "arguments": req.arguments},
            )
            return GateResult(
                decision="deny",
                policy_rule="DRY_RUN_SHADOW_MODE",
                reason="DRY_RUN_MODE active: write/destructive call simulated and blocked.",
                audit_sequence_id=seq_id,
                audit_hash=entry_hash,
            )

        if spec.requires_hitl:
            chk = self.hitl_store.stage(
                run_id=req.run_id,
                tenant_id=claims.tenant_id,
                requester_sub=claims.sub,
                agent_id=req.agent_id,
                tool_name=req.tool_name,
                arguments=req.arguments,
                rationale=req.rationale,
            )
            seq_id, entry_hash = self.audit_logger.append(
                run_id=req.run_id,
                tenant_id=claims.tenant_id,
                agent_id=req.agent_id,
                actor_sub=claims.sub,
                event_type="HITL_STAGED",
                payload={
                    "checkpoint_id": chk.checkpoint_id,
                    "tool_name": req.tool_name,
                    "args_sha256": chk.args_sha256,
                },
            )
            return GateResult(
                decision="stage_for_hitl",
                policy_rule="HITL_REQUIRED",
                reason=f"Staged '{req.tool_name}' for human approval ({chk.checkpoint_id}).",
                staging_id=chk.checkpoint_id,
                audit_sequence_id=seq_id,
                audit_hash=entry_hash,
            )

        seq_id, entry_hash = self.audit_logger.append(
            run_id=req.run_id,
            tenant_id=claims.tenant_id,
            agent_id=req.agent_id,
            actor_sub=claims.sub,
            event_type="TOOL_CALL_ALLOWED",
            payload={"tool_name": req.tool_name},
        )
        return GateResult(
            decision="allow",
            policy_rule="POLICY_ALLOW",
            reason=f"Tool '{req.tool_name}' allowed.",
            audit_sequence_id=seq_id,
            audit_hash=entry_hash,
        )


class ActionExecutionAdapter(Protocol):
    """Protocol for Shadow-Pilot vs. live MCP Gateway post-HITL execution."""

    adapter_name: str

    def dispatch_action(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        idempotency_key: str,
        bearer_token: str | None = None,
    ) -> dict[str, Any]:
        """Dispatch an approved ERP payment or supplier dispute action."""


class DryRunExecutionAdapter:
    """Default Shadow-Pilot adapter: zero outbound network calls, deterministic stub."""

    adapter_name: str = "dry_run_adapter"

    def dispatch_action(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        idempotency_key: str,
        bearer_token: str | None = None,
    ) -> dict[str, Any]:
        _ = bearer_token
        return {
            "mode": "dry_run_simulated",
            "adapter": self.adapter_name,
            "tool_name": tool_name,
            "idempotency_key": idempotency_key,
            "dispatched": False,
            "args_sha256": compute_canonical_args_hash(arguments),
        }


class MCPGatewayExecutionAdapter:
    """Dispatches approved actions to mcp-zero-trust-gateway with Idempotency-Key."""

    adapter_name: str = "mcp_gateway_adapter"

    def __init__(
        self,
        *,
        gateway_url: str,
        timeout_seconds: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    def dispatch_action(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        idempotency_key: str,
        bearer_token: str | None = None,
    ) -> dict[str, Any]:
        headers: dict[str, str] = {"Idempotency-Key": idempotency_key}
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        with httpx.Client(
            base_url=self.gateway_url,
            timeout=self.timeout_seconds,
            transport=self._transport,
        ) as client:
            resp = client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": idempotency_key,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": arguments},
                },
            )
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
            return data


class CloudflareBYOKExtractorAdapter:
    """Zero-secret BYOK extractor stripping provider keys & injecting cf-aig-skip-cache."""

    FORBIDDEN_PROVIDER_HEADERS: frozenset[str] = frozenset(
        {"x-goog-api-key", "x-api-key", "openai-api-key"}
    )

    def __init__(
        self,
        *,
        account_id: str,
        gateway_id: str,
        secret_context: SecretContext,
        timeout_seconds: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = (
            f"https://gateway.ai.cloudflare.com/v1/{account_id}/{gateway_id}/compat"
        )
        self.secret_context = secret_context
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    def _strip_provider_keys_hook(self, request: httpx.Request) -> None:
        """Guarantee Python never transmits raw provider API keys over the wire."""
        for header_name in list(request.headers.keys()):
            if header_name.lower() in self.FORBIDDEN_PROVIDER_HEADERS:
                del request.headers[header_name]
        request.headers["cf-aig-skip-cache"] = "true"
        request.headers["cf-aig-authorization"] = (
            f"Bearer {self.secret_context.api_token.get_secret_value()}"
        )

    def extract_structured(
        self,
        *,
        model_id: str,
        masked_xml_payload: str,
        idempotency_key: str,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        headers = dict(extra_headers or {})
        headers["Idempotency-Key"] = idempotency_key
        with httpx.Client(
            base_url=self.base_url,
            timeout=self.timeout_seconds,
            transport=self._transport,
            event_hooks={"request": [self._strip_provider_keys_hook]},
        ) as client:
            resp = client.post(
                "/chat/completions",
                headers=headers,
                json={
                    "model": model_id,
                    "messages": [{"role": "user", "content": masked_xml_payload}],
                },
            )
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
            return data
