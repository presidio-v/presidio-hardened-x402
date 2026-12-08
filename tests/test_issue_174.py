"""Regression tests for #174 (weekly review 2026-12-05).

- Regex mode never drops a requested entity silently: PERSON & co. warn, and the
  client refuses them when it screens locally.
- A policy file's [mpa] section is validated but not enforced, and says so.
- The README's MPA signature format is the one the engine accepts.
- The Helm chart refuses to render without an explicit image tag.
"""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from presidio_x402 import HardenedX402Client, ScreeningClient
from presidio_x402._types import PaymentDetails, PaymentResponse
from presidio_x402.audit_log import NullAuditWriter
from presidio_x402.mpa import build_countersignature
from presidio_x402.pii_filter import PIIFilter
from presidio_x402.x402_policy_schema import load_policy_file

ROOT = Path(__file__).resolve().parents[1]


async def _signer(details: PaymentDetails) -> PaymentResponse:
    return PaymentResponse(token="t", details=details)  # noqa: S106


def _client(**kwargs) -> HardenedX402Client:
    return HardenedX402Client(payment_signer=_signer, audit_writer=NullAuditWriter(), **kwargs)


# --- PII: unsupported regex entities -----------------------------------------


def test_regex_filter_reports_and_warns_unsupported(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="presidio_x402.pii_filter"):
        filt = PIIFilter(mode="regex", entities=["EMAIL_ADDRESS", "PERSON", "LOCATION"])
    assert filt.unsupported_entities == {"PERSON", "LOCATION"}
    assert "NOT redacted" in caplog.text and "PERSON" in caplog.text


def test_regex_filter_supported_entities_are_quiet(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="presidio_x402.pii_filter"):
        filt = PIIFilter(mode="regex", entities=["EMAIL_ADDRESS", "WORKLOAD_CLASS"])
    assert filt.unsupported_entities == frozenset()
    assert caplog.text == ""


def test_default_entities_have_nothing_unsupported() -> None:
    assert PIIFilter().unsupported_entities == frozenset()


def test_client_refuses_person_in_local_regex_mode() -> None:
    with pytest.raises(ValueError, match=r"PERSON.*pii_mode='nlp'"):
        _client(pii_entities=["EMAIL_ADDRESS", "PERSON", "US_SSN", "CREDIT_CARD"])


def test_client_allows_person_with_remote_screening() -> None:
    # The remote screener may run NER; the local filter only warns.
    client = _client(
        pii_entities=["EMAIL_ADDRESS", "PERSON"],
        remote_screening=True,
        screening_client=ScreeningClient("https://screen.example.test", "k"),
    )
    assert client is not None


@pytest.mark.parametrize("skill", [".claude/skills/x402/SKILL.md", ".cursor/skills/x402/SKILL.md"])
def test_skill_example_constructs(skill: str) -> None:
    # Round 2 of #174: the agent skill ships in two copies; both examples must build.
    text = (ROOT / skill).read_text(encoding="utf-8")
    lists = re.findall(r"pii_entities=(\[[^\]]*\])", text)
    assert lists, f"no pii_entities example in {skill}"
    for literal in lists:
        _client(pii_entities=eval(literal))  # noqa: S307 - list literal from our own docs


@pytest.mark.parametrize("skill", [".claude/skills/x402/SKILL.md", ".cursor/skills/x402/SKILL.md"])
def test_skill_never_pairs_person_with_regex_mode(skill: str) -> None:
    # Round 3 of #174: prose (e.g. the sample plan line) must not report PERSON for a
    # local regex-mode setup either, whatever spelling the entity list uses.
    for line in (ROOT / skill).read_text(encoding="utf-8").splitlines():
        if re.search(r"\bPERSON\b", line) and "nlp" not in line:
            assert "regex" not in line and "entities=" not in line, line


def test_readme_quick_start_constructs() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    block = readme.split("### After (presidio-hardened-x402)", 1)[1]
    m = re.search(r"pii_entities=(\[[^\]]*\])", block)
    assert m, "Quick Start pii_entities not found"
    entities = eval(m.group(1))  # noqa: S307 - a list literal from our own README
    _client(pii_entities=entities)  # must not raise


# --- Policy-as-code: [mpa] ----------------------------------------------------

_MPA_TOML = """max_per_call_usd = 0.10
daily_limit_usd = 5.0

[mpa]
threshold = 1

[[mpa.approvers]]
approver_id = "alice"
mode = "webhook"
webhook_url = "https://approvals.example.test/alice"
"""


def test_policy_file_mpa_section_warns(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = tmp_path / "policy.toml"
    path.write_text(_MPA_TOML)
    with caplog.at_level(logging.WARNING, logger="presidio_x402.x402_policy_schema"):
        policy = load_policy_file(path)
    assert policy.max_per_call_usd == pytest.approx(0.10)
    assert "NOT enforced" in caplog.text and "mpa_engine=" in caplog.text


def test_policy_file_without_mpa_is_quiet(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "policy.toml"
    path.write_text("max_per_call_usd = 0.10\ndaily_limit_usd = 5.0\n")
    with caplog.at_level(logging.WARNING, logger="presidio_x402.x402_policy_schema"):
        load_policy_file(path)
    assert caplog.text == ""


def test_readme_mpa_signature_format_matches_engine() -> None:
    details = PaymentDetails(
        resource_url="https://api.example.test/r",
        pay_to="0xABCDEF1234567890",
        amount="1.00",
        currency="USDC",
        network="base-mainnet",
        deadline_seconds=300,
    )
    sig = build_countersignature(b"secret", details, 1.0)
    assert re.fullmatch(r"\d+:[0-9a-f]{64}", sig)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert '"<unix_ts>:<hmac_hex>"' in readme
    assert '"hex_sig"' not in readme


# --- Helm ----------------------------------------------------------------------

_HELM = shutil.which("helm")


@pytest.mark.skipif(_HELM is None, reason="helm CLI not available")
def test_helm_requires_image_tag() -> None:
    chart = str(ROOT / "helm")
    bad = subprocess.run(  # noqa: S603 - fixed argv
        [_HELM, "template", "x402", chart], capture_output=True, text=True, check=False
    )
    assert bad.returncode != 0 and "set image.tag" in bad.stderr
    ok = subprocess.run(  # noqa: S603 - fixed argv
        [_HELM, "template", "x402", chart, "--set", "image.tag=0.15.1"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0, ok.stderr
    assert ":0.15.1" in ok.stdout
