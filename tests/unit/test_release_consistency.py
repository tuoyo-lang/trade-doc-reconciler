"""Enforce release version parity across pyproject.toml, API_VERSION, config, and README."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from trade_doc_reconciler import API_VERSION
from trade_doc_reconciler.contracts import ReconcilerConfig


def test_release_version_consistency() -> None:
    pyproject_data: dict[str, Any] = tomllib.loads(
        Path("pyproject.toml").read_text(encoding="utf-8")
    )
    project_version = str(pyproject_data["project"]["version"])
    readme_text = Path("README.md").read_text(encoding="utf-8")

    assert project_version == API_VERSION
    assert ReconcilerConfig().api_version == API_VERSION
    assert f"v{API_VERSION}" in readme_text
