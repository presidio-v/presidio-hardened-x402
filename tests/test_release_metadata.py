"""Release metadata that scanners do not check (weekly-review #169, #170)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_helm_app_version_tracks_the_package():
    """A release that skips the chart ships stale chart metadata (#169)."""
    chart = (ROOT / "helm" / "Chart.yaml").read_text(encoding="utf-8")
    match = re.search(r'^appVersion:\s*"([^"]+)"', chart, re.M)
    if match is None:
        raise AssertionError("helm/Chart.yaml has no quoted appVersion")
    released = re.findall(
        r"^## \[(\d+\.\d+\.\d+)\]", (ROOT / "CHANGELOG.md").read_text("utf-8"), re.M
    )
    assert match.group(1) in (_pyproject()["project"]["version"], released[0])


def test_reference_sdk_pin_is_past_the_august_2026_cap_fixes():
    """x402 SDK spending-cap fixes shipped without advisories, so pip-audit would
    not flag an older pin (#170). The SDK is used only by the experiments extra."""
    extras = _pyproject()["project"]["optional-dependencies"]
    pins = [d for deps in extras.values() for d in deps if re.match(r"x402(\[|=|>|<|~|$)", d)]
    assert pins, "expected the reference SDK only in an extra"
    for pin in pins:
        match = re.search(r"==\s*(\d+)\.(\d+)\.(\d+)", pin)
        assert match, f"x402 SDK must be pinned exactly: {pin}"
        assert tuple(int(x) for x in match.groups()) >= (2, 20, 0), pin
    runtime = _pyproject()["project"]["dependencies"]
    assert not [d for d in runtime if re.match(r"x402(\[|=|>|<|~|$)", d)]
