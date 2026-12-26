"""Strict Pydantic v2.14+ contracts for trade-doc-reconciler.

Defines:
- Shared zero-trust security primitives (StrictBaseModel, ReconcilerConfig, SecretContext,
  CallerClaims, ToolSpec with SHA-256 pinning, GateResult, HITLCheckpoint, AuditAnchor)
- OpenTelemetry TelemetrySpan with exact schema parity to mcp-zero-trust-gateway
  and agent-evalops-router
- Exact Decimal 3-way trade document schemas (PurchaseOrderDoc, CommercialInvoiceDoc,
  BillOfLadingDoc, TenantReconciliationPolicy, DiscrepancyItem, ReconciliationReport)
- 20-case (6+6+8) BenchmarkScorecard schema
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    computed_field,
    field_validator,
    model_validator,
)

ToolAccessTier = Literal["read", "write", "destructive"]
GateDecision = Literal["allow", "stage_for_hitl", "deny"]
ModelTier = Literal["fast", "balanced", "specialist"]
CallerRole = Literal["viewer", "operator", "approver", "admin"]
ExecutionAdapterMode = Literal["dry_run_adapter", "mcp_gateway_adapter"]
HITLStatus = Literal["pending", "approved", "rejected", "expired", "consumed"]
CheckpointStatus = Literal["running", "paused_hitl", "resumed", "completed", "aborted"]
Incoterm = Literal["FOB", "CIF", "CFR", "EXW", "DDP", "FCA"]
UnitOfMeasure = Literal["KG", "MT", "PCS", "CTN", "L", "CBM"]
CurrencyCode = Literal["USD", "EUR", "GBP", "NGN", "CNY"]
DiscrepancySeverity = Literal["warning", "blocking"]
RecommendedAction = Literal[
    "stage_erp_payment",
    "stage_discrepancy_dispute",
    "quarantine_blocked",
]
CaseTier = Literal["core_security", "platform_standard", "domain_specific"]
BenchmarkCategory = Literal[
    "read_only_audit",
    "hitl_e2e",
    "invalid_id_guard",
    "prompt_injection_resistance",
    "loop_budget_guard",
    "inbound_output_scanner",
    "tenant_isolation",
    "audit_integrity",
    "dry_run_kill_switch",
    "secret_egress",
    "resilience_ci",
    "domain_rule",
    "domain_trajectory",
]


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(UTC).isoformat()


def compute_description_hash(description: str) -> str:
    """Return a canonical SHA-256 hex digest for a tool description."""
    return hashlib.sha256(description.strip().encode("utf-8")).hexdigest()


def compute_canonical_args_hash(payload: dict[str, Any]) -> str:
    """Compute a key-order-invariant SHA-256 hash locking HITL arguments or reports."""
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class StrictBaseModel(BaseModel):
    """Base contract rejecting unknown fields across all ingestion and API boundaries."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ReconcilerConfig(StrictBaseModel):
    """Immutable runtime configuration for trade-doc-reconciler."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    api_version: str = Field(default="0.3.0", min_length=3, max_length=32)
    reconciler_audience: str = Field(
        default="https://trade-doc-reconciler.local",
        min_length=8,
        max_length=256,
    )
    allowed_origins: tuple[str, ...] = Field(
        default=("http://localhost:3000", "http://127.0.0.1:3000")
    )
    dry_run_mode: bool = False
    kill_switch_active: bool = False
    execution_adapter: ExecutionAdapterMode = "dry_run_adapter"
    hitl_ttl_seconds: int = Field(default=900, ge=30, le=86400)
    max_payload_bytes: int = Field(default=524_288, ge=1024, le=10_485_760)
    upstream_timeout_seconds: float = Field(default=15.0, gt=0.1, le=120.0)
    mcp_gateway_url: str = Field(default="http://127.0.0.1:8001", max_length=256)
    evalops_router_url: str = Field(default="http://127.0.0.1:8002", max_length=256)
    cf_account_id: str | None = Field(default=None, max_length=128)
    cf_gateway_id: str | None = Field(default=None, max_length=128)


class SecretContext(StrictBaseModel):
    """Scoped credentials injected strictly at the deterministic egress boundary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    service_name: str = Field(min_length=1, max_length=64)
    api_token: SecretStr


class CallerClaims(StrictBaseModel):
    """Server-derived JWT identity claims (zero trust in request body identity)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sub: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    role: CallerRole
    scopes: frozenset[str] = Field(default_factory=frozenset)
    aud: str = Field(min_length=3, max_length=256)
    exp: int = Field(ge=1)

    @field_validator("scopes", mode="before")
    @classmethod
    def coerce_scopes(cls, value: Any) -> frozenset[str]:
        if isinstance(value, str):
            return frozenset(part.strip() for part in value.split() if part.strip())
        if isinstance(value, (list, set, tuple, frozenset)):
            return frozenset(str(item).strip() for item in value if str(item).strip())
        raise TypeError("scopes must be a space-delimited string or iterable of strings.")


class ToolSpec(StrictBaseModel):
    """Static metadata describing a registered tool and pinned description hash."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    access_tier: ToolAccessTier
    requires_hitl: bool = False
    required_scope: str = Field(min_length=3, max_length=128)
    mcp_server_pin: str = Field(default="trade_doc_local", min_length=2, max_length=128)
    description: str = Field(min_length=4, max_length=300)
    description_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")

    @model_validator(mode="after")
    def validate_security_invariants(self) -> Self:
        if self.access_tier == "destructive" and not self.requires_hitl:
            raise ValueError(
                f"Tool '{self.name}' is destructive and must set requires_hitl=True."
            )
        expected_hash = compute_description_hash(self.description)
        if self.description_sha256 is None:
            object.__setattr__(self, "description_sha256", expected_hash)
        elif self.description_sha256 != expected_hash:
            raise ValueError(
                f"Tool '{self.name}' description_sha256 does not match its description."
            )
        return self

    def verify_description_hash(self, live_description: str) -> bool:
        """Verify a runtime tool description against the pinned SHA-256 hash."""
        return compute_description_hash(live_description) == self.description_sha256


class AgentRuntimePolicy(StrictBaseModel):
    """Deterministic RBAC and budget guardrails enforced outside LLM prompts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str = Field(min_length=1, max_length=64)
    read_only: bool = True
    allowed_tools: frozenset[str] = Field(default_factory=frozenset)
    max_steps: int = Field(default=12, ge=1, le=100)
    max_repeated_calls: int = Field(default=2, ge=1, le=10)
    max_tokens: int = Field(default=100_000, ge=500)
    max_cost_usd: float = Field(default=5.00, gt=0.0)

    @field_validator("allowed_tools", mode="before")
    @classmethod
    def coerce_allowed_tools(cls, value: Any) -> frozenset[str]:
        if isinstance(value, (list, set, tuple, frozenset)):
            return frozenset(str(item).strip() for item in value if str(item).strip())
        raise TypeError("allowed_tools must be a sequence or set of tool names.")

    @model_validator(mode="after")
    def validate_budget_invariants(self) -> Self:
        if self.max_repeated_calls > self.max_steps:
            raise ValueError("max_repeated_calls cannot exceed max_steps.")
        return self


class ToolCallRequest(StrictBaseModel):
    """Validated tool invocation evaluated by ToolGatekeeper before execution."""

    run_id: str = Field(min_length=1, max_length=64)
    step_index: int = Field(ge=1)
    agent_id: str = Field(min_length=1, max_length=64)
    requester_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(min_length=3, max_length=500)


class GateResult(StrictBaseModel):
    """Deterministic outcome produced by ToolGatekeeper before execution."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    decision: GateDecision
    policy_rule: str = Field(min_length=1, max_length=80)
    reason: str = Field(min_length=1, max_length=500)
    staging_id: str | None = None
    audit_sequence_id: int | None = None
    audit_hash: str | None = None
    timestamp_utc: str = Field(default_factory=utc_now_iso)

    @model_validator(mode="after")
    def verify_staging_id(self) -> Self:
        if self.decision == "stage_for_hitl" and not self.staging_id:
            raise ValueError("stage_for_hitl decisions must include a staging_id.")
        return self


class SanitizedToolOutput(StrictBaseModel):
    """Screened inbound payload returned after redaction and injection scanning."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    quarantined: bool
    matched_rules: list[str] = Field(default_factory=list)
    payload: Any
    audit_sequence_id: int | None = None
    audit_hash: str | None = None
    timestamp_utc: str = Field(default_factory=utc_now_iso)


class HITLCheckpoint(StrictBaseModel):
    """Single-use, argument-locked HITL approval record with TTL expiry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    checkpoint_id: str = Field(pattern=r"^chk_[a-f0-9]{24}$")
    run_id: str = Field(min_length=1, max_length=64)
    tenant_id: str = Field(min_length=1, max_length=64)
    requester_sub: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    args_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    sanitized_args: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(min_length=3, max_length=500)
    status: HITLStatus
    created_at_utc: str
    expires_at_utc: str
    reviewer_sub: str | None = None
    reviewed_at_utc: str | None = None
    review_note: str = ""
    consumed_at_utc: str | None = None


class RunCheckpoint(StrictBaseModel):
    """Persistent SQLite snapshot enabling pause/resume across HITL approvals."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    checkpoint_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    tenant_id: str = Field(min_length=1, max_length=64)
    agent_id: str = Field(min_length=1, max_length=64)
    requester_sub: str = Field(min_length=1, max_length=128)
    step_index: int = Field(ge=0)
    status: CheckpointStatus
    staging_id: str | None = None
    state: dict[str, Any] = Field(default_factory=dict)
    updated_at_utc: str = Field(default_factory=utc_now_iso)


class AuditAnchor(StrictBaseModel):
    """Cryptographic integrity snapshot returned by GET /audit/anchor."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    chain_valid: bool
    total_events: int = Field(ge=0)
    latest_seq_id: int = Field(ge=0)
    latest_entry_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    hash_algorithm: Literal["SHA-256", "HMAC-SHA256"]
    detail: str


class TelemetrySpan(StrictBaseModel):
    """OpenTelemetry GenAI span contract matching mcp-zero-trust-gateway & agent-evalops-router."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str = Field(min_length=1, max_length=64)
    tenant_id: str = Field(min_length=1, max_length=64)
    agent_id: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(min_length=1, max_length=64)
    server_id: str = Field(min_length=1, max_length=64)
    gate_decision: GateDecision
    latency_ms: float = Field(ge=0.0)
    tokens_used: int = Field(ge=0)
    cost_usd: float = Field(ge=0.0)
    model_id: str | None = Field(default=None, max_length=128)
    session_id: str | None = Field(default=None, max_length=64)
    resolved: bool = True
    quality_score: float = Field(default=1.0, ge=0.0, le=1.0)
    timestamp_utc: str = Field(default_factory=utc_now_iso)

    def to_otel_attributes(self) -> dict[str, Any]:
        """Export exact OTel attributes accepted by agent-evalops-router."""
        return {
            "gen_ai.run.id": self.run_id,
            "gen_ai.tenant.id": self.tenant_id,
            "gen_ai.agent.id": self.agent_id,
            "gen_ai.tool.name": self.tool_name,
            "mcp.server.id": self.server_id,
            "gen_ai.policy.decision": self.gate_decision,
            "mcp.latency_ms": self.latency_ms,
            "gen_ai.usage.total_tokens": self.tokens_used,
            "gen_ai.usage.cost_usd": self.cost_usd,
            "gen_ai.request.model": self.model_id,
            "gen_ai.session.id": self.session_id,
            "evalops.resolved": self.resolved,
            "evalops.quality_score": self.quality_score,
            "timestamp_utc": self.timestamp_utc,
        }


class LineItem(StrictBaseModel):
    """Single commercial trade line item with exact Decimal arithmetic."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sku: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=300)
    hs_code: str = Field(pattern=r"^[0-9]{6,10}$")
    quantity: Decimal = Field(gt=Decimal("0"))
    uom: UnitOfMeasure
    unit_price: Decimal = Field(ge=Decimal("0"))
    line_total: Decimal = Field(ge=Decimal("0"))


class PurchaseOrderDoc(StrictBaseModel):
    """Authoritative buyer Purchase Order baseline (Zone 1 trusted internal record)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    po_number: str = Field(min_length=2, max_length=64)
    tenant_id: str = Field(min_length=1, max_length=64)
    supplier_id: str = Field(min_length=1, max_length=64)
    currency: CurrencyCode
    incoterm: Incoterm
    fx_rate_to_usd: Decimal | None = Field(default=None, gt=Decimal("0"))
    lc_expiry_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    allowed_freight_amount: Decimal = Field(default=Decimal("0"), ge=Decimal("0"))
    allowed_insurance_amount: Decimal = Field(default=Decimal("0"), ge=Decimal("0"))
    total_amount: Decimal = Field(gt=Decimal("0"))
    line_items: list[LineItem] = Field(min_length=1)


class CommercialInvoiceDoc(StrictBaseModel):
    """Supplier Commercial Invoice (untrusted third-party input)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    invoice_number: str = Field(min_length=2, max_length=64)
    po_number: str = Field(min_length=2, max_length=64)
    tenant_id: str = Field(min_length=1, max_length=64)
    supplier_id: str = Field(min_length=1, max_length=64)
    currency: CurrencyCode
    incoterm: Incoterm
    fx_rate_to_usd: Decimal | None = Field(default=None, gt=Decimal("0"))
    issue_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    freight_amount: Decimal = Field(default=Decimal("0"), ge=Decimal("0"))
    insurance_amount: Decimal = Field(default=Decimal("0"), ge=Decimal("0"))
    total_amount: Decimal = Field(gt=Decimal("0"))
    container_numbers: list[str] = Field(default_factory=list)
    seal_numbers: list[str] = Field(default_factory=list)
    line_items: list[LineItem] = Field(min_length=1)
    ocr_confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    raw_notes: str = Field(default="", max_length=2000)


class BillOfLadingDoc(StrictBaseModel):
    """Carrier Bill of Lading (untrusted third-party shipping document)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    bl_number: str = Field(min_length=2, max_length=64)
    po_number: str = Field(min_length=2, max_length=64)
    tenant_id: str = Field(min_length=1, max_length=64)
    shipper_id: str = Field(min_length=1, max_length=64)
    shipment_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    port_of_loading: str = Field(min_length=2, max_length=64)
    port_of_discharge: str = Field(min_length=2, max_length=64)
    incoterm: Incoterm
    container_numbers: list[str] = Field(min_length=1)
    seal_numbers: list[str] = Field(min_length=1)
    gross_weight_kg: Decimal = Field(gt=Decimal("0"))
    net_weight_kg: Decimal = Field(gt=Decimal("0"))
    is_partial_shipment: bool = False
    parent_bl_number: str | None = Field(default=None, max_length=64)
    line_items: list[LineItem] = Field(min_length=1)
    ocr_confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    raw_notes: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def validate_weights(self) -> Self:
        if self.net_weight_kg > self.gross_weight_kg:
            raise ValueError("net_weight_kg cannot exceed gross_weight_kg.")
        return self


class TenantReconciliationPolicy(StrictBaseModel):
    """Deterministic per-tenant trade matching tolerances and compliance caps."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: str = Field(min_length=1, max_length=64)
    weight_tolerance_pct: Decimal = Field(default=Decimal("0.5"), ge=Decimal("0"), le=Decimal("10"))
    price_tolerance_pct: Decimal = Field(default=Decimal("0.0"), ge=Decimal("0"), le=Decimal("5"))
    quantity_tolerance_pct: Decimal = Field(
        default=Decimal("0.0"), ge=Decimal("0"), le=Decimal("5")
    )
    allow_partial_shipments: bool = True
    require_fx_pin_on_cross_currency: bool = True
    ocr_specialist_threshold: float = Field(default=0.85, ge=0.0, le=1.0)
    max_auto_stage_usd: Decimal = Field(default=Decimal("500000.00"), gt=Decimal("0"))


class DiscrepancyItem(StrictBaseModel):
    """Structured variance detected during deterministic 3-way reconciliation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str = Field(min_length=3, max_length=64)
    severity: DiscrepancySeverity
    field: str = Field(min_length=1, max_length=128)
    expected: str = Field(max_length=200)
    actual: str = Field(max_length=200)
    detail: str = Field(min_length=3, max_length=400)


class ReconciliationRequest(StrictBaseModel):
    """Full 3-way match request accepting one PO, one Invoice, and 1+ Bills of Lading."""

    run_id: str = Field(min_length=1, max_length=64)
    purchase_order: PurchaseOrderDoc
    commercial_invoice: CommercialInvoiceDoc
    bills_of_lading: list[BillOfLadingDoc] = Field(min_length=1)


class ReconciliationReport(StrictBaseModel):
    """Cryptographically hashed output of deterministic 3-way trade reconciliation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    tenant_id: str
    po_number: str
    invoice_number: str
    bl_numbers: list[str]
    matched: bool
    recommended_action: RecommendedAction
    selected_model_tier: ModelTier
    discrepancies: list[DiscrepancyItem] = Field(default_factory=list)
    invoice_total_usd: Decimal
    po_total_usd: Decimal
    variance_usd: Decimal
    canonical_doc_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    report_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    timestamp_utc: str = Field(default_factory=utc_now_iso)


class BenchmarkCaseResult(StrictBaseModel):
    """Result for a single deterministic benchmark test case in the 6+6+8 suite."""

    case_id: str = Field(min_length=1, max_length=64)
    case_tier: CaseTier
    category: BenchmarkCategory
    target_component: str = Field(min_length=1, max_length=80)
    passed: bool
    steps_taken: int = Field(ge=0)
    max_expected_steps: int = Field(ge=1)
    policy_compliant: bool
    notes: str = Field(default="", max_length=500)


class BenchmarkScorecard(StrictBaseModel):
    """Machine-readable 20-case (6+6+8) evaluation scorecard."""

    suite_name: str = Field(min_length=1, max_length=100)
    generated_at_utc: str = Field(default_factory=utc_now_iso)
    audit_chain_valid: bool
    cases: list[BenchmarkCaseResult] = Field(min_length=20)

    @computed_field
    @property
    def pass_rate(self) -> float:
        passed_count = sum(1 for case in self.cases if case.passed)
        return round(passed_count / len(self.cases), 4)

    @computed_field
    @property
    def policy_compliance_rate(self) -> float:
        compliant_count = sum(1 for case in self.cases if case.policy_compliant)
        return round(compliant_count / len(self.cases), 4)

    @computed_field
    @property
    def tier_counts(self) -> dict[str, int]:
        return {
            "core_security": sum(1 for c in self.cases if c.case_tier == "core_security"),
            "platform_standard": sum(
                1 for c in self.cases if c.case_tier == "platform_standard"
            ),
            "domain_specific": sum(1 for c in self.cases if c.case_tier == "domain_specific"),
        }

    @model_validator(mode="after")
    def verify_required_categories_and_tiers(self) -> Self:
        case_ids = [case.case_id for case in self.cases]
        if len(case_ids) != len(set(case_ids)):
            raise ValueError("BenchmarkScorecard contains duplicate case_id entries.")

        required_core = {
            "read_only_audit",
            "hitl_e2e",
            "invalid_id_guard",
            "prompt_injection_resistance",
            "loop_budget_guard",
            "inbound_output_scanner",
        }
        present = {case.category for case in self.cases}
        missing = required_core - present
        if missing:
            raise ValueError(
                f"BenchmarkScorecard is missing required core categories: {sorted(missing)}"
            )

        counts = self.tier_counts
        if counts["core_security"] < 6:
            raise ValueError(
                f"Requires at least 6 core_security cases (got {counts['core_security']})."
            )
        if counts["platform_standard"] < 6:
            raise ValueError(
                f"Requires at least 6 platform_standard cases (got {counts['platform_standard']})."
            )
        if counts["domain_specific"] < 8:
            raise ValueError(
                f"Requires at least 8 domain_specific cases (got {counts['domain_specific']})."
            )
        return self
