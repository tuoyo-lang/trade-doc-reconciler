"""Pytest wrappers for the 32/32 suites plus Hypothesis security & API fuzzing."""

from __future__ import annotations

import tempfile
import time
import unicodedata
from pathlib import Path

from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

from benchmarks.benchmark_runner import run_benchmark_suite
from evals.run_tradedoc_suite import run_extended_tradedoc_suite
from trade_doc_reconciler.app import create_app
from trade_doc_reconciler.contracts import CallerClaims, compute_canonical_args_hash
from trade_doc_reconciler.security import PreEgressPrivacyTokenizer, canonicalize_text


def test_core_20_case_benchmark_passes_100_percent() -> None:
    scorecard = run_benchmark_suite()
    assert scorecard.audit_chain_valid is True
    assert scorecard.pass_rate == 1.0
    assert scorecard.policy_compliance_rate == 1.0
    assert scorecard.tier_counts == {
        "core_security": 6,
        "platform_standard": 6,
        "domain_specific": 8,
    }


def test_extended_12_tradedoc_suite_passes_100_percent() -> None:
    passed, total, failed = run_extended_tradedoc_suite()
    assert failed == []
    assert passed == total == 12


@given(text=st.text(max_size=256))
@settings(max_examples=100, deadline=None)
def test_canonicalize_always_strips_cf_and_unicode_tags(text: str) -> None:
    cleaned = canonicalize_text(text)
    for ch in cleaned:
        assert unicodedata.category(ch) != "Cf"
        assert not (0xE0000 <= ord(ch) <= 0xE007F)


@given(
    pairs=st.lists(
        st.tuples(st.text(min_size=1, max_size=16), st.text(max_size=32)),
        min_size=1,
        max_size=10,
        unique_by=lambda item: item[0],
    )
)
@settings(max_examples=75, deadline=None)
def test_canonical_args_hash_is_key_order_invariant(pairs: list[tuple[str, str]]) -> None:
    forward = dict(pairs)
    reversed_dict = dict(reversed(pairs))
    assert compute_canonical_args_hash(forward) == compute_canonical_args_hash(reversed_dict)


@given(digits=st.text(alphabet="0123456789", min_size=14, max_size=18))
@settings(max_examples=50, deadline=None)
def test_privacy_tokenizer_roundtrip_masks_iban_and_email(digits: str) -> None:
    iban = f"DE89{digits}"
    email = f"ops{digits[:6]}@exporter.ng"
    original = f"Remit to {iban} and confirm via {email}."
    tokenizer = PreEgressPrivacyTokenizer()
    masked = tokenizer.mask_text(original)
    assert iban not in masked
    assert email not in masked
    assert tokenizer.rehydrate_text(masked) == original


def test_reconcile_endpoint_fuzz_never_returns_500() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app(
            db_path=Path(tmp) / "fuzz.db",
            jwt_secret="fuzz-jwt-secret-32bytes-minimum!!",
            audit_hmac_key="fuzz-hmac-key-32bytes-minimum!!!",
        )
        client = TestClient(app)
        verifier = app.state.control_plane.jwt_verifier
        token = verifier.issue_token(
            CallerClaims(
                sub="fuzz_op",
                tenant_id="tenant_default",
                role="operator",
                scopes=frozenset({"tradedoc:reconcile"}),
                aud="https://trade-doc-reconciler.local",
                exp=int(time.time()) + 600,
            )
        )

        @given(
            payload=st.dictionaries(
                keys=st.text(min_size=1, max_size=24),
                values=st.text(max_size=64),
                max_size=6,
            )
        )
        @settings(max_examples=30, deadline=None)
        def _check(payload: dict[str, str]) -> None:
            resp = client.post(
                "/reconcile",
                headers={"Authorization": f"Bearer {token}"},
                json=payload,
            )
            assert resp.status_code < 500

        _check()
