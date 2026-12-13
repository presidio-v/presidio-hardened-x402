# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""Headline invariants of experiments/transmission (reference x402 SDK, in-process).

Skipped unless the ``experiments`` extra (``x402==2.30.0``, fastapi) is installed.
The invariant tests run in regex mode, so they do not depend on a spaCy model; the
reproducibility tests compare the committed result files with a fresh run.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

# The reference SDK imports py_ecc, which raises the interpreter recursion limit to
# 100000 for the whole process. With that limit, the deep-JSON tests elsewhere in the
# suite overflow the C stack (segfault) instead of raising RecursionError, so the
# limit is put back once this module has imported what it needs.
_RECURSION_LIMIT = sys.getrecursionlimit()
pytest.importorskip("x402")
pytest.importorskip("fastapi")

from experiments.transmission.run_transmission import (  # noqa: E402
    PII,
    RESULTS_DIR,
    _gateway_has_offer_parsing,
    find_pii,
    normalise_results,
    output_names,
    render_summary,
    run_experiment,
)

sys.setrecursionlimit(_RECURSION_LIMIT)


@pytest.fixture(autouse=True)
def _restore_recursion_limit():
    """The SDK's EVM modules also load lazily during a run; undo their limit each time."""
    yield
    sys.setrecursionlimit(_RECURSION_LIMIT)


FAC = "resource_server->facilitator"
C2RS = "client->resource_server"
REPO = Path(__file__).resolve().parent.parent
PARSING_SRC = REPO.parent / "public-parsing" / "src"


@pytest.fixture(scope="module")
def results():
    return asyncio.run(run_experiment("regex"))


def _run(results, scenario, version, arm):
    return next(
        r
        for r in results["runs"]
        if r["scenario"] == scenario and r["version"] == version and r["arm"] == arm
    )


def _pii(run, channel, label_prefix=""):
    found: set[str] = set()
    for m in run["messages"]:
        if m["channel"] == channel and m["label"].startswith(label_prefix):
            found |= set(m["pii_found"])
    return found


def _fac_ops(run):
    return [r["op"] for r in run["notes"]["facilitator"]]


def test_meta(results):
    assert results["meta"]["sdk"] == "x402==2.30.0"
    assert results["meta"]["pii_mode"] == "regex"


def test_sdk_facilitator_checks_the_signature(results):
    for version in (1, 2):
        ok = _run(results, "p1_url", version, "reference")
        assert ok["payment_completed"]
        assert ok["notes"]["facilitator"] == [
            {"op": "verify", "isValid": True},
            {"op": "settle", "success": True},
        ]
        bad = _run(results, "p1_url", version, "tamper_sig")
        assert not bad["payment_completed"]
        assert bad["notes"]["facilitator"][0]["isValid"] is False
        assert "signature" in bad["notes"]["facilitator"][0]["invalidReason"]


def test_url_only_reaches_facilitator_in_v1_full_url_and_v2_reference(results):
    for version in (1, 2):
        run = _run(results, "p1_url", version, "reference")
        assert {"name", "email"} <= _pii(run, FAC, "POST /verify")
        assert not {"dob", "phone"} & _pii(run, FAC)


def test_v1_path_only_resource_keeps_url_identifiers_from_facilitator(results):
    run = _run(results, "p1_url_v1path", 1, "reference")
    assert run["payment_completed"]
    assert _pii(run, FAC) == set()


def test_v1_facilitator_gets_server_copy_whatever_the_client_does(results):
    for arm in ("omit", "redact"):
        run = _run(results, "p1_url_desc", 1, arm)
        assert run["payment_completed"], arm
        assert _pii(run, FAC, "POST /verify") == set(PII), arm
        assert run["facilitator_diff_vs_reference"]["/verify"] == "", arm


def test_v2_omit_passes_sdk_verification_and_removes_pii(results):
    for scenario in ("p1_url", "p1_url_desc"):
        run = _run(results, scenario, 2, "omit")
        assert run["payment_completed"]
        assert _fac_ops(run) == ["verify", "settle"]
        assert _pii(run, FAC) == set()


def test_v2_redact_regex_mode_leaves_name_and_dob(results):
    run = _run(results, "p1_url_desc", 2, "redact")
    assert run["payment_completed"]
    found = _pii(run, FAC, "POST /verify")
    assert {"name", "dob"} <= found
    assert not {"email", "phone"} & found


def test_block_sends_one_request_and_nothing_to_facilitator(results):
    for version in (1, 2):
        run = _run(results, "p1_url", version, "block")
        assert not run["payment_completed"]
        requests = [m for m in run["messages"] if m["channel"] == C2RS]
        assert len(requests) == 1
        assert {"name", "email"} <= set(requests[0]["pii_found"])
        assert not any(m["label"].startswith("POST") for m in run["messages"])


def test_presidio_gateway_reads_real_offers_only_with_offer_parsing(results):
    """0.15.1 (f6ed019) never found a spec offer, so it never signed and stayed at 402.
    With offer parsing the signer is reached once; this arm's placeholder token cannot
    settle, so the payment still does not complete."""
    parses = _gateway_has_offer_parsing()
    for version in (1, 2):
        run = _run(results, "p1_url", version, "presidio_gateway")
        assert not run["payment_completed"]
        assert run["notes"]["gateway"]["signer_invocations"] == (1 if parses else 0)
        if not parses:
            assert run["final_status"] == 402


def test_bazaar_extension_channel(results):
    omit = _run(results, "p2_path_bazaar", 2, "omit")
    assert omit["payment_completed"]
    assert "name" in _pii(omit, FAC, "POST /verify")
    omit_all = _run(results, "p2_path_bazaar", 2, "omit_all")
    assert omit_all["payment_completed"]
    assert _pii(omit_all, FAC) == set()
    # Altering an advertised extension info field is rejected by the resource server.
    oracle = _run(results, "p2_path_bazaar", 2, "oracle_redact")
    assert not oracle["payment_completed"]
    assert oracle["notes"]["facilitator"] == []


def test_registered_client_extension_undoes_omit_all(results):
    run = _run(results, "p2_path_bazaar", 2, "omit_all_builder_code")
    assert run["payment_completed"]
    assert "name" in _pii(run, FAC, "POST /verify")


def test_every_resource_server_request_carries_query_identifier(results):
    for run in results["runs"]:
        for m in run["messages"]:
            if m["channel"] == C2RS:
                assert "email" in m["pii_found"], (run["arm"], m["label"])


def test_find_pii_views():
    assert find_pii(b"GET /x?n=JANE%2520DOE HTTP/1.1")["name"] == ["pct2"]
    assert find_pii(b'{"d": "jane.doe\\u0040example.com"}')["email"] == ["json"]
    assert "digits" in find_pii(b"tel (202) 555 0143")["phone_digits"]
    hdr = b"HTTP/1.1 402\r\npayment-required: eyJuIjoiSmFuZSJ9\r\n\r\n"  # {"n":"Jane"}
    assert find_pii(hdr)["first"] == ["b64", "b64+pct"]
    assert "first" not in find_pii(b"Janet")


def test_summary_renders(results):
    assert "## Headline" in render_summary(results)


# ---------------------------------------------------------------------------
# Committed result files equal a fresh run (volatile fields normalised)
# ---------------------------------------------------------------------------


# httpx advertises zstd in Accept-Encoding when the optional zstandard package is
# installed (langsmith, in the langchain extra, pulls it in), so the header records
# the test machine, not the gateway. Mask its value and take exactly those bytes out
# of byte_length; every other byte is still compared.
_ACCEPT_ENCODING = re.compile(r"(?im)^(accept-encoding: )(.*?)(\r?)$")


def _comparable(results: dict) -> dict:
    out = normalise_results(results)
    for run in out["runs"]:
        for m in run["messages"]:
            masked = 0

            def _mask(match: re.Match[str]) -> str:
                nonlocal masked
                masked += len(match.group(2))
                return match.group(1) + "<enc>" + match.group(3)

            m["raw"] = _ACCEPT_ENCODING.sub(_mask, m["raw"])
            if "byte_length" in m:
                m["byte_length"] -= masked
    return out


def _committed(pii_mode: str, gateway: bool) -> dict:
    path = RESULTS_DIR / output_names(pii_mode, gateway)[0]
    if not path.exists():
        pytest.skip(f"{path.name} not present")
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("pii_mode", ["regex", "nlp"])
def test_committed_results_match_fresh_run(pii_mode, results):
    # These files record the gateway before offer parsing (f6ed019, release 0.15.1); a
    # library that parses offers cannot reproduce them. Run at that commit to check them.
    if _gateway_has_offer_parsing():
        pytest.skip("pre-offer-parsing results: reproduce at f6ed019 (release 0.15.1)")
    if pii_mode == "nlp" and importlib.util.find_spec("en_core_web_lg") is None:
        pytest.skip("en_core_web_lg not installed")
    fresh = results if pii_mode == "regex" else asyncio.run(run_experiment("nlp"))
    assert _comparable(fresh) == _comparable(_committed(pii_mode, False))


@pytest.mark.parametrize("pii_mode", ["regex", "nlp"])
def test_committed_gateway_offer_parsing_results_match_fresh_run(pii_mode, tmp_path):
    # The offer-parsing gateway: a sibling checkout of that branch if present (how the
    # committed results were produced), else this repository once it carries the change.
    if PARSING_SRC.is_dir():
        env = {**os.environ, "PYTHONPATH": str(PARSING_SRC)}
    elif _gateway_has_offer_parsing():
        env = dict(os.environ)
    else:
        pytest.skip("presidio_x402 without offer parsing and no offer-parsing checkout")
    if pii_mode == "nlp" and importlib.util.find_spec("en_core_web_lg") is None:
        pytest.skip("en_core_web_lg not installed")
    committed = _committed(pii_mode, True)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "experiments.transmission.run_transmission",
            "--pii-mode",
            pii_mode,
            "--gateway-offer-parsing",
            "--out-dir",
            str(tmp_path),
        ],
        cwd=REPO,
        env=env,
        check=True,
        capture_output=True,
    )
    fresh = json.loads((tmp_path / output_names(pii_mode, True)[0]).read_text("utf-8"))
    assert _comparable(fresh) == _comparable(committed)
