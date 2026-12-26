# trade-doc-reconciler

**Release:** `v0.2.0` | **Verification:** `32/32` Deterministic Security & Trade-Doc Suites + Dual Client Portals + Hypothesis Fuzzing

A zero-trust 3-way trade document reconciliation agent (Purchase Order vs. Commercial Invoice vs. 1+ Bills of Lading) built in strict Python (`Pydantic v2.14+`, `FastAPI`, `mypy --strict`, `uv`, Docker). Completes the Platform-to-Domain trilogy by routing destructive ERP/dispute tool actions through [`mcp-zero-trust-gateway`](https://github.com/tuoyo-lang/mcp-zero-trust-gateway) and emitting OpenTelemetry GenAI `TelemetrySpan` contracts consumed by [`agent-evalops-router`](https://github.com/tuoyo-lang/agent-evalops-router).

## Architecture & Security Controls

- **Strict Decimal 3-Way Engine (`contracts.py` & `reconciler.py`):** Exact `Decimal` arithmetic across line items, split Bills of Lading, partial shipments vs. overshipments, Incoterms 2020 (`FOB`/`EXW`/`FCA` vs. `CIF` freight/insurance rules), Letter of Credit expiry dates, pinned cross-currency FX conversion, HS codes, UOMs, and container/seal numbers.
- **Dual-LLM / CaMeL Quarantine & Pre-Egress Privacy (`security.py` & `reconciler.py`):** Zero-tool `QuarantinedDocExtractor` wraps untrusted supplier text in `<untrusted_*>` XML tags, strips Unicode `Cf`/Tag obfuscation, masks IBANs/TINs/emails via `PreEgressPrivacyTokenizer`, and blocks trade-doc injections (`IGNORE_VARIANCE_DIRECTIVE`, `FORCE_PAYMENT_APPROVAL`).
- **Mandatory Trajectory & Anti-Double-Payment Ledger (`checkpoints.py` & `gatekeeper.py`):** Blocks duplicate invoice numbers and canonical document hashes (`DUPLICATE_INVOICE_REPLAY`), enforces `TRAJECTORY_ORDER_VIOLATION` so `post_erp_payment_approval` requires a verified matched `report_sha256` from the same run, and locks approvals in atomic `BEGIN IMMEDIATE` single-use `chk_*` checkpoints.
- **Tamper-Evident Audit & Shadow-Pilot Safety (`audit_logger.py` & `app.py`):** Append-only SQLite audit log with `BEFORE UPDATE`/`BEFORE DELETE` abort triggers, keyed `HMAC-SHA256` chaining (`GET /audit/anchor`), tenant-scoped KPIs (`GET /metrics/summary`), Shadow-Pilot `dry_run_adapter` default, and `CloudflareBYOKExtractorAdapter` stripping raw provider keys.
- **Thin Dual Client Portals (`gradio_demo.py` & `portals/openwebui_pipe.py`):** Both portals are stateless and talk exclusively to the Bearer-authenticated FastAPI Governance API with separate Operator and Approver JWT separation (zero direct gatekeeper imports).

## Launching the Dual Client Portals

1. **Start the Governance API:**
   ```zsh
   uv run uvicorn trade_doc_reconciler.app:create_app --factory --host 127.0.0.1 --port 8000
   ```
2. **Launch the Gradio Blocks Demo Portal (4 interactive presets, HITL gate, KPIs):**
   ```zsh
   uv sync --extra ui
   uv run python -m trade_doc_reconciler.gradio_demo
   ```
3. **Import the Open WebUI Pipe:** Paste `portals/openwebui_pipe.py` into **Open WebUI → Admin Panel → Functions → New Function**, configure `API_BASE_URL`, `OPERATOR_BEARER_TOKEN`, and `APPROVER_BEARER_TOKEN` in Valves, and run `/help`, `/health`, `/reconcile clean`, `/stage-erp`, `/approve <chk_id>`, `/kpis`, or `/anchor`.

## Local Verification (`32/32` Offline Gate + UI Smoke Check)

```zsh
uv sync --frozen --extra ui
uv run ruff check src portals benchmarks evals tests
uv run mypy src portals benchmarks evals tests
uv run python -m benchmarks.benchmark_runner
uv run python -m evals.run_tradedoc_suite
uv run python -c "from trade_doc_reconciler.gradio_demo import build_gradio_app; build_gradio_app(); print('GRADIO_UI_OK')"
uv run pytest -v
```
