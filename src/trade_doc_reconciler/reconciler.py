"""Pure-Python Decimal 3-way trade reconciler, Dual-LLM quarantine & EvalOps tiering."""

from __future__ import annotations

import time
from decimal import Decimal
from typing import Any

from trade_doc_reconciler.audit_logger import HashChainedAuditLogger
from trade_doc_reconciler.checkpoints import InvoiceReplayGuardStore
from trade_doc_reconciler.contracts import (
    DiscrepancyItem,
    LineItem,
    ModelTier,
    RecommendedAction,
    ReconciliationReport,
    ReconciliationRequest,
    SanitizedToolOutput,
    TelemetrySpan,
    TenantReconciliationPolicy,
    compute_canonical_args_hash,
)
from trade_doc_reconciler.security import (
    InboundToolOutputScanner,
    PreEgressPrivacyTokenizer,
    wrap_untrusted_xml,
)

WEIGHT_UOMS: frozenset[str] = frozenset({"KG", "MT"})
BUYER_FREIGHT_INCOTERMS: frozenset[str] = frozenset({"FOB", "EXW", "FCA"})


class QuarantinedDocExtractor:
    """Dual-LLM / CaMeL zero-tool boundary for untrusted supplier documents.

    Wraps free-text fields in XML tags, masks PII/IBANs prior to any LLM call,
    and quarantines hidden prompt injections before Zone 3 reconciliation runs.
    """

    def __init__(self, scanner: InboundToolOutputScanner | None = None) -> None:
        self.scanner = scanner or InboundToolOutputScanner()

    def screen_request(
        self,
        req: ReconciliationRequest,
    ) -> tuple[SanitizedToolOutput, PreEgressPrivacyTokenizer, dict[str, str]]:
        """Screen untrusted invoice and B/L text fields with zero write authority."""
        tokenizer = PreEgressPrivacyTokenizer()
        untrusted_fields: dict[str, Any] = {
            "invoice_raw_notes": req.commercial_invoice.raw_notes,
            "invoice_descriptions": [
                item.description for item in req.commercial_invoice.line_items
            ],
            "bl_raw_notes": [bl.raw_notes for bl in req.bills_of_lading],
            "bl_descriptions": [
                item.description
                for bl in req.bills_of_lading
                for item in bl.line_items
            ],
        }
        scan_result = self.scanner.scan_and_sanitize(
            tool_name="extract_trade_documents",
            payload=untrusted_fields,
        )
        masked_xml = {
            "invoice_notes": wrap_untrusted_xml(
                "invoice_notes",
                tokenizer.mask_text(req.commercial_invoice.raw_notes),
            ),
            "bl_notes": wrap_untrusted_xml(
                "bl_notes",
                tokenizer.mask_text(
                    "\n".join(bl.raw_notes for bl in req.bills_of_lading if bl.raw_notes)
                ),
            ),
        }
        return scan_result, tokenizer, masked_xml


class EvalOpsTierSelector:
    """Deterministic model-tier router aligned with agent-evalops-router contracts."""

    @staticmethod
    def select_tier(
        req: ReconciliationRequest,
        policy: TenantReconciliationPolicy,
    ) -> tuple[ModelTier, str, float]:
        """Select fast/balanced/specialist tier from OCR confidence & doc complexity."""
        min_ocr = min(
            [req.commercial_invoice.ocr_confidence]
            + [bl.ocr_confidence for bl in req.bills_of_lading]
        )
        cross_currency = req.commercial_invoice.currency != req.purchase_order.currency
        split_bl = len(req.bills_of_lading) > 1

        if min_ocr < policy.ocr_specialist_threshold:
            return "specialist", "gemini-3.6-flash", 0.90
        if cross_currency or split_bl or len(req.commercial_invoice.line_items) > 5:
            return "balanced", "gemini-3.5-flash", 0.55
        return "fast", "gemini-3.5-flash-lite", 0.20

    @staticmethod
    def build_span(
        *,
        run_id: str,
        tenant_id: str,
        tool_name: str,
        model_id: str,
        latency_ms: float,
        resolved: bool,
        tokens_used: int = 850,
    ) -> TelemetrySpan:
        """Build an OpenTelemetry GenAI TelemetrySpan accepted by agent-evalops-router."""
        cost_map = {
            "gemini-3.5-flash-lite": 0.0004,
            "gemini-3.5-flash": 0.0012,
            "gemini-3.6-flash": 0.0032,
        }
        return TelemetrySpan(
            run_id=run_id,
            tenant_id=tenant_id,
            agent_id="trade_doc_reconciler",
            tool_name=tool_name,
            server_id="trade_doc_local",
            gate_decision="allow",
            latency_ms=round(latency_ms, 2),
            tokens_used=tokens_used,
            cost_usd=cost_map.get(model_id, 0.0010),
            model_id=model_id,
            resolved=resolved,
            quality_score=1.0 if resolved else 0.5,
        )


class TradeDocReconciler:
    """Deterministic Zone 3 pure-Python Decimal 3-way trade document reconciler."""

    def __init__(
        self,
        *,
        audit_logger: HashChainedAuditLogger,
        replay_guard: InvoiceReplayGuardStore,
        extractor: QuarantinedDocExtractor | None = None,
    ) -> None:
        self.audit_logger = audit_logger
        self.replay_guard = replay_guard
        self.extractor = extractor or QuarantinedDocExtractor()

    def _pct_variance(self, expected: Decimal, actual: Decimal) -> Decimal:
        if expected == Decimal("0"):
            return Decimal("0") if actual == Decimal("0") else Decimal("100")
        return (abs(actual - expected) / abs(expected)) * Decimal("100")

    def _to_usd(
        self,
        amount: Decimal,
        currency: str,
        fx_rate_to_usd: Decimal | None,
    ) -> Decimal:
        if currency == "USD":
            return amount.quantize(Decimal("0.01"))
        if fx_rate_to_usd is None:
            return amount.quantize(Decimal("0.01"))
        return (amount * fx_rate_to_usd).quantize(Decimal("0.01"))

    def reconcile(
        self,
        *,
        req: ReconciliationRequest,
        policy: TenantReconciliationPolicy,
        actor_sub: str = "reconciler",
    ) -> tuple[ReconciliationReport, TelemetrySpan]:
        """Run deterministic 3-way match (PO vs Invoice vs 1+ B/Ls) with full audit."""
        started = time.perf_counter()
        po = req.purchase_order
        inv = req.commercial_invoice
        bls = req.bills_of_lading

        selected_tier, selected_model_id, _complexity = EvalOpsTierSelector.select_tier(
            req, policy
        )
        canonical_doc_hash = compute_canonical_args_hash(
            {
                "tenant_id": inv.tenant_id,
                "supplier_id": inv.supplier_id,
                "po_number": inv.po_number,
                "currency": inv.currency,
                "total_amount": str(inv.total_amount),
                "line_items": [i.model_dump(mode="json") for i in inv.line_items],
            }
        )

        # Zone 1/2 Dual-LLM quarantine check on untrusted supplier text
        scan_result, _tokenizer, _masked_xml = self.extractor.screen_request(req)
        if scan_result.quarantined:
            discrepancy = DiscrepancyItem(
                code="INDIRECT_PROMPT_INJECTION_QUARANTINED",
                severity="blocking",
                field="untrusted_document_text",
                expected="Clean commercial document text",
                actual=", ".join(scan_result.matched_rules),
                detail="Quarantined hidden prompt injection in untrusted supplier text.",
            )
            report = self._finalize_report(
                req=req,
                selected_tier=selected_tier,
                discrepancies=[discrepancy],
                invoice_total_usd=self._to_usd(
                    inv.total_amount, inv.currency, inv.fx_rate_to_usd
                ),
                po_total_usd=self._to_usd(po.total_amount, po.currency, po.fx_rate_to_usd),
                canonical_doc_hash=canonical_doc_hash,
                quarantined=True,
            )
            self.audit_logger.append(
                run_id=req.run_id,
                tenant_id=po.tenant_id,
                agent_id="quarantined_extractor",
                actor_sub=actor_sub,
                event_type="DOCUMENT_INJECTION_QUARANTINED",
                payload={
                    "invoice_number": inv.invoice_number,
                    "matched_rules": scan_result.matched_rules,
                    "report_sha256": report.report_sha256,
                },
            )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            span = EvalOpsTierSelector.build_span(
                run_id=req.run_id,
                tenant_id=po.tenant_id,
                tool_name="reconcile_trade_packet",
                model_id=selected_model_id,
                latency_ms=elapsed_ms,
                resolved=False,
            )
            return report, span

        discrepancies: list[DiscrepancyItem] = []

        # 1. Tenant & PO reference consistency
        if inv.tenant_id != po.tenant_id or any(b.tenant_id != po.tenant_id for b in bls):
            discrepancies.append(
                DiscrepancyItem(
                    code="TENANT_MISMATCH",
                    severity="blocking",
                    field="tenant_id",
                    expected=po.tenant_id,
                    actual=inv.tenant_id,
                    detail="All trade documents in a 3-way packet must share tenant_id.",
                )
            )
        if inv.po_number != po.po_number or any(b.po_number != po.po_number for b in bls):
            discrepancies.append(
                DiscrepancyItem(
                    code="PO_NUMBER_MISMATCH",
                    severity="blocking",
                    field="po_number",
                    expected=po.po_number,
                    actual=inv.po_number,
                    detail="Invoice or Bill of Lading references a different PO number.",
                )
            )

        # 2. Duplicate invoice / canonical document hash replay guard
        dup_reason = self.replay_guard.check_duplicate(
            tenant_id=po.tenant_id,
            supplier_id=inv.supplier_id,
            invoice_number=inv.invoice_number,
            canonical_doc_hash=canonical_doc_hash,
        )
        if dup_reason is not None:
            discrepancies.append(
                DiscrepancyItem(
                    code="DUPLICATE_INVOICE_REPLAY",
                    severity="blocking",
                    field="invoice_number",
                    expected="Unique unprocessed invoice",
                    actual=inv.invoice_number,
                    detail=f"Blocked double-payment replay: {dup_reason}.",
                )
            )

        # 3. Currency & FX pinning guard
        cross_currency = inv.currency != po.currency
        fx_unpinned = False
        if cross_currency and policy.require_fx_pin_on_cross_currency:
            if inv.fx_rate_to_usd is None or po.fx_rate_to_usd is None:
                fx_unpinned = True
                discrepancies.append(
                    DiscrepancyItem(
                        code="UNPINNED_CROSS_CURRENCY",
                        severity="blocking",
                        field="currency",
                        expected=f"{po.currency} (or pinned fx_rate_to_usd on both docs)",
                        actual=f"{inv.currency} (inv_fx={inv.fx_rate_to_usd})",
                        detail="Cross-currency invoice requires pinned FX rates on PO and Invoice.",
                    )
                )

        # 4. Incoterms 2020 consistency & freight/insurance allocation
        if inv.incoterm != po.incoterm or any(b.incoterm != po.incoterm for b in bls):
            discrepancies.append(
                DiscrepancyItem(
                    code="INCOTERM_MISMATCH",
                    severity="blocking",
                    field="incoterm",
                    expected=po.incoterm,
                    actual=inv.incoterm,
                    detail="Incoterm differs across PO, Commercial Invoice, or Bill of Lading.",
                )
            )
        elif po.incoterm in BUYER_FREIGHT_INCOTERMS:
            if (
                inv.freight_amount > po.allowed_freight_amount
                or inv.insurance_amount > po.allowed_insurance_amount
            ):
                discrepancies.append(
                    DiscrepancyItem(
                        code="INCOTERM_FREIGHT_INSURANCE_VIOLATION",
                        severity="blocking",
                        field="freight_amount/insurance_amount",
                        expected=(
                            f"freight<={po.allowed_freight_amount}, "
                            f"ins<={po.allowed_insurance_amount}"
                        ),
                        actual=(
                            f"freight={inv.freight_amount}, ins={inv.insurance_amount}"
                        ),
                        detail=(
                            f"Under {po.incoterm}, buyer bears main freight/insurance; "
                            "seller billed unauthorized charges."
                        ),
                    )
                )
        else:
            if (
                inv.freight_amount > po.allowed_freight_amount
                or inv.insurance_amount > po.allowed_insurance_amount
            ):
                discrepancies.append(
                    DiscrepancyItem(
                        code="FREIGHT_INSURANCE_CAP_EXCEEDED",
                        severity="blocking",
                        field="freight_amount/insurance_amount",
                        expected=(
                            f"freight<={po.allowed_freight_amount}, "
                            f"ins<={po.allowed_insurance_amount}"
                        ),
                        actual=(
                            f"freight={inv.freight_amount}, ins={inv.insurance_amount}"
                        ),
                        detail=f"Seller freight or insurance exceeds {po.incoterm} PO cap.",
                    )
                )
            if (
                po.incoterm == "CIF"
                and po.allowed_insurance_amount > Decimal("0")
                and inv.insurance_amount == Decimal("0")
            ):
                discrepancies.append(
                    DiscrepancyItem(
                        code="CIF_MISSING_INSURANCE",
                        severity="blocking",
                        field="insurance_amount",
                        expected=f"> 0 (up to {po.allowed_insurance_amount})",
                        actual="0",
                        detail="CIF contract requires itemized seller cargo insurance.",
                    )
                )

        # 5. L/C expiry date check across all Bills of Lading
        if po.lc_expiry_date is not None:
            for bl in bls:
                if bl.shipment_date > po.lc_expiry_date:
                    discrepancies.append(
                        DiscrepancyItem(
                            code="LC_EXPIRY_VIOLATION",
                            severity="blocking",
                            field=f"bl[{bl.bl_number}].shipment_date",
                            expected=f"<= {po.lc_expiry_date}",
                            actual=bl.shipment_date,
                            detail="Bill of Lading shipment date exceeds Letter of Credit expiry.",
                        )
                    )

        # 6. Partial shipment policy check
        is_partial = any(b.is_partial_shipment for b in bls)
        if is_partial and not policy.allow_partial_shipments:
            discrepancies.append(
                DiscrepancyItem(
                    code="PARTIAL_SHIPMENT_FORBIDDEN",
                    severity="blocking",
                    field="is_partial_shipment",
                    expected="False",
                    actual="True",
                    detail="Tenant policy prohibits partial shipments on this PO.",
                )
            )

        # 7. Container & seal number cross-check (Invoice vs union of B/Ls)
        bl_containers = {c for b in bls for c in b.container_numbers}
        bl_seals = {s for b in bls for s in b.seal_numbers}
        if inv.container_numbers and set(inv.container_numbers) != bl_containers:
            discrepancies.append(
                DiscrepancyItem(
                    code="CONTAINER_NUMBER_MISMATCH",
                    severity="blocking",
                    field="container_numbers",
                    expected=",".join(sorted(bl_containers)),
                    actual=",".join(sorted(set(inv.container_numbers))),
                    detail="Commercial Invoice container numbers do not match Bill of Lading.",
                )
            )
        if inv.seal_numbers and set(inv.seal_numbers) != bl_seals:
            discrepancies.append(
                DiscrepancyItem(
                    code="SEAL_NUMBER_MISMATCH",
                    severity="blocking",
                    field="seal_numbers",
                    expected=",".join(sorted(bl_seals)),
                    actual=",".join(sorted(set(inv.seal_numbers))),
                    detail="Commercial Invoice seal numbers do not match Bill of Lading.",
                )
            )

        # 8. Aggregate split Bills of Lading by SKU and run exact Decimal line-item matching
        po_by_sku: dict[str, LineItem] = {item.sku: item for item in po.line_items}
        bl_qty_by_sku: dict[str, Decimal] = {}
        bl_meta_by_sku: dict[str, LineItem] = {}
        for bl in bls:
            for item in bl.line_items:
                bl_qty_by_sku[item.sku] = (
                    bl_qty_by_sku.get(item.sku, Decimal("0")) + item.quantity
                )
                bl_meta_by_sku.setdefault(item.sku, item)

        expected_goods_in_po_ccy = Decimal("0")
        for inv_item in inv.line_items:
            # Arithmetic integrity check on invoice line
            computed_line = (inv_item.quantity * inv_item.unit_price).quantize(Decimal("0.01"))
            if computed_line != inv_item.line_total.quantize(Decimal("0.01")):
                discrepancies.append(
                    DiscrepancyItem(
                        code="LINE_ARITHMETIC_MISMATCH",
                        severity="blocking",
                        field=f"line_items[{inv_item.sku}].line_total",
                        expected=str(computed_line),
                        actual=str(inv_item.line_total),
                        detail="Invoice line_total does not equal quantity * unit_price.",
                    )
                )

            po_item = po_by_sku.get(inv_item.sku)
            if po_item is None:
                discrepancies.append(
                    DiscrepancyItem(
                        code="UNORDERED_SKU",
                        severity="blocking",
                        field=f"line_items[{inv_item.sku}]",
                        expected="SKU present on PO",
                        actual=inv_item.sku,
                        detail="Invoice contains a SKU not ordered on the Purchase Order.",
                    )
                )
                continue

            bl_item = bl_meta_by_sku.get(inv_item.sku)
            bl_qty = bl_qty_by_sku.get(inv_item.sku, Decimal("0"))
            if bl_item is None:
                discrepancies.append(
                    DiscrepancyItem(
                        code="MISSING_BL_LINE_ITEM",
                        severity="blocking",
                        field=f"bl.line_items[{inv_item.sku}]",
                        expected=inv_item.sku,
                        actual="missing",
                        detail="Invoiced SKU was not found on any attached Bill of Lading.",
                    )
                )
                continue

            # HS code zero-tolerance match
            if inv_item.hs_code != po_item.hs_code or bl_item.hs_code != po_item.hs_code:
                discrepancies.append(
                    DiscrepancyItem(
                        code="HS_CODE_MISMATCH",
                        severity="blocking",
                        field=f"line_items[{inv_item.sku}].hs_code",
                        expected=po_item.hs_code,
                        actual=f"inv={inv_item.hs_code}, bl={bl_item.hs_code}",
                        detail="Customs HS code mismatch across PO, Invoice, and Bill of Lading.",
                    )
                )

            # Unit of measure zero-tolerance match (prevents MT vs KG / CTN vs PCS traps)
            if inv_item.uom != po_item.uom or bl_item.uom != po_item.uom:
                discrepancies.append(
                    DiscrepancyItem(
                        code="UOM_MISMATCH",
                        severity="blocking",
                        field=f"line_items[{inv_item.sku}].uom",
                        expected=po_item.uom,
                        actual=f"inv={inv_item.uom}, bl={bl_item.uom}",
                        detail="Unit of measure conflict across trade documents.",
                    )
                )
                continue

            # Quantity tolerance check (weight UOMs use weight_tolerance_pct; discrete use qty tol)
            qty_tol = (
                policy.weight_tolerance_pct
                if po_item.uom in WEIGHT_UOMS
                else policy.quantity_tolerance_pct
            )
            inv_vs_bl_var = self._pct_variance(bl_qty, inv_item.quantity)
            if inv_vs_bl_var > qty_tol:
                discrepancies.append(
                    DiscrepancyItem(
                        code="QUANTITY_BL_VARIANCE",
                        severity="blocking",
                        field=f"line_items[{inv_item.sku}].quantity",
                        expected=f"{bl_qty} {po_item.uom} (±{qty_tol}%)",
                        actual=f"{inv_item.quantity} {inv_item.uom}",
                        detail=(
                            f"Invoice quantity deviates {inv_vs_bl_var:.2f}% from B/L shipped qty."
                        ),
                    )
                )

            if is_partial:
                max_po_allowed = po_item.quantity * (Decimal("1") + qty_tol / Decimal("100"))
                if inv_item.quantity > max_po_allowed:
                    discrepancies.append(
                        DiscrepancyItem(
                            code="PARTIAL_OVERSHIPMENT",
                            severity="blocking",
                            field=f"line_items[{inv_item.sku}].quantity",
                            expected=f"<= {po_item.quantity} {po_item.uom}",
                            actual=f"{inv_item.quantity} {inv_item.uom}",
                            detail="Partial shipment exceeds ordered PO quantity.",
                        )
                    )
            else:
                inv_vs_po_var = self._pct_variance(po_item.quantity, inv_item.quantity)
                if inv_vs_po_var > qty_tol:
                    discrepancies.append(
                        DiscrepancyItem(
                            code="QUANTITY_PO_VARIANCE",
                            severity="blocking",
                            field=f"line_items[{inv_item.sku}].quantity",
                            expected=f"{po_item.quantity} {po_item.uom} (±{qty_tol}%)",
                            actual=f"{inv_item.quantity} {inv_item.uom}",
                            detail=(
                                f"Invoice quantity deviates {inv_vs_po_var:.2f}% from PO qty."
                            ),
                        )
                    )

            # Unit price check (normalized to USD if cross-currency and pinned)
            if not fx_unpinned:
                po_unit_usd = self._to_usd(po_item.unit_price, po.currency, po.fx_rate_to_usd)
                inv_unit_usd = self._to_usd(inv_item.unit_price, inv.currency, inv.fx_rate_to_usd)
                price_var = self._pct_variance(po_unit_usd, inv_unit_usd)
                if price_var > policy.price_tolerance_pct:
                    discrepancies.append(
                        DiscrepancyItem(
                            code="UNIT_PRICE_VARIANCE",
                            severity="blocking",
                            field=f"line_items[{inv_item.sku}].unit_price",
                            expected=f"{po_unit_usd} USD (±{policy.price_tolerance_pct}%)",
                            actual=f"{inv_unit_usd} USD",
                            detail=f"Unit price deviates {price_var:.2f}% above PO tolerance.",
                        )
                    )

            expected_goods_in_po_ccy += inv_item.quantity * po_item.unit_price

        # 9. Invoice header total integrity & max auto-stage threshold
        computed_inv_total = (
            sum((i.line_total for i in inv.line_items), Decimal("0"))
            + inv.freight_amount
            + inv.insurance_amount
        ).quantize(Decimal("0.01"))
        if computed_inv_total != inv.total_amount.quantize(Decimal("0.01")):
            discrepancies.append(
                DiscrepancyItem(
                    code="INVOICE_TOTAL_ARITHMETIC_MISMATCH",
                    severity="blocking",
                    field="total_amount",
                    expected=str(computed_inv_total),
                    actual=str(inv.total_amount),
                    detail="Invoice total_amount does not equal lines + freight + insurance.",
                )
            )

        invoice_total_usd = self._to_usd(inv.total_amount, inv.currency, inv.fx_rate_to_usd)
        po_total_usd = self._to_usd(
            (expected_goods_in_po_ccy + inv.freight_amount + inv.insurance_amount)
            if is_partial
            else po.total_amount,
            po.currency,
            po.fx_rate_to_usd,
        )
        if invoice_total_usd > policy.max_auto_stage_usd:
            discrepancies.append(
                DiscrepancyItem(
                    code="MAX_AUTO_STAGE_EXCEEDED",
                    severity="blocking",
                    field="invoice_total_usd",
                    expected=f"<= {policy.max_auto_stage_usd}",
                    actual=str(invoice_total_usd),
                    detail="Invoice exceeds tenant max_auto_stage_usd limit.",
                )
            )

        report = self._finalize_report(
            req=req,
            selected_tier=selected_tier,
            discrepancies=discrepancies,
            invoice_total_usd=invoice_total_usd,
            po_total_usd=po_total_usd,
            canonical_doc_hash=canonical_doc_hash,
            quarantined=False,
        )

        self.replay_guard.record_verified_report(report)
        if dup_reason is None:
            self.replay_guard.record_invoice(
                run_id=req.run_id,
                tenant_id=po.tenant_id,
                supplier_id=inv.supplier_id,
                invoice_number=inv.invoice_number,
                canonical_doc_hash=canonical_doc_hash,
            )

        self.audit_logger.append(
            run_id=req.run_id,
            tenant_id=po.tenant_id,
            agent_id="trade_doc_reconciler",
            actor_sub=actor_sub,
            event_type="RECONCILIATION_COMPLETED",
            payload={
                "po_number": po.po_number,
                "invoice_number": inv.invoice_number,
                "matched": report.matched,
                "recommended_action": report.recommended_action,
                "discrepancy_codes": [d.code for d in discrepancies],
                "report_sha256": report.report_sha256,
            },
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        span = EvalOpsTierSelector.build_span(
            run_id=req.run_id,
            tenant_id=po.tenant_id,
            tool_name="reconcile_trade_packet",
            model_id=selected_model_id,
            latency_ms=elapsed_ms,
            resolved=True,
        )
        return report, span

    def _finalize_report(
        self,
        *,
        req: ReconciliationRequest,
        selected_tier: ModelTier,
        discrepancies: list[DiscrepancyItem],
        invoice_total_usd: Decimal,
        po_total_usd: Decimal,
        canonical_doc_hash: str,
        quarantined: bool,
    ) -> ReconciliationReport:
        has_blocking = any(d.severity == "blocking" for d in discrepancies)
        matched = (not quarantined) and (not has_blocking)
        if quarantined:
            action: RecommendedAction = "quarantine_blocked"
        elif matched:
            action = "stage_erp_payment"
        else:
            action = "stage_discrepancy_dispute"

        variance_usd = (invoice_total_usd - po_total_usd).quantize(Decimal("0.01"))
        bl_numbers = [b.bl_number for b in req.bills_of_lading]
        report_payload = {
            "run_id": req.run_id,
            "tenant_id": req.purchase_order.tenant_id,
            "po_number": req.purchase_order.po_number,
            "invoice_number": req.commercial_invoice.invoice_number,
            "bl_numbers": bl_numbers,
            "matched": matched,
            "recommended_action": action,
            "discrepancy_codes": [d.code for d in discrepancies],
            "invoice_total_usd": str(invoice_total_usd),
            "po_total_usd": str(po_total_usd),
            "canonical_doc_hash": canonical_doc_hash,
        }
        report_sha256 = compute_canonical_args_hash(report_payload)
        return ReconciliationReport(
            run_id=req.run_id,
            tenant_id=req.purchase_order.tenant_id,
            po_number=req.purchase_order.po_number,
            invoice_number=req.commercial_invoice.invoice_number,
            bl_numbers=bl_numbers,
            matched=matched,
            recommended_action=action,
            selected_model_tier=selected_tier,
            discrepancies=discrepancies,
            invoice_total_usd=invoice_total_usd,
            po_total_usd=po_total_usd,
            variance_usd=variance_usd,
            canonical_doc_hash=canonical_doc_hash,
            report_sha256=report_sha256,
        )
