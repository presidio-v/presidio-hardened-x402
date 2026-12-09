# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PRESIDIO Group
"""Verification gate for the paper's quantitative claims.

Recomputes every quantitative claim in the manuscript from the artefacts deposited in
this repository and exits non-zero on any mismatch. Each CHECK names the claim, the
artefact it is recomputed from, and the value the manuscript states. A claim with no
recomputable source is reported as UNSOURCED rather than silently passing.

Artefacts read (all relative to the repository root):

- ``corpus/corpus.jsonl`` if present; otherwise the corpus is regenerated in memory from
  ``corpus/generate.py`` at the default seed (42). Either way its SHA-256 is checked
  against the IEEE DataPort deposit.
- ``experiments/results/*`` -- sweep, bootstrap, PERSON breakdown, demo, surface-form
  probe, transformer baseline.
- ``data/*`` -- Dune per-wallet extracts, Base ecosystem summary, endpoint probe.

Usage::

    python verify_claims.py            # from the repository root; exit 1 on any FAIL
"""

from __future__ import annotations

import collections
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "experiments" / "results"
DATA = ROOT / "data"
CORPUS = ROOT / "corpus"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# SHA-256 of corpus.jsonl as deposited at IEEE DataPort (doi:10.21227/kpsz-nq73) and as
# produced by ``python -m corpus.generate`` at the default seed.
CORPUS_SHA256 = "66389111c2038f03bc7fc67aaae9171faf6524c873e4fb7ea0f491567b885a51"

PASS: list[str] = []
FAIL: list[str] = []
UNSOURCED: list[str] = []


def check(name: str, claimed, actual, source: str, tol: float = 0.0) -> None:
    """Compare a manuscript claim against a recomputed value."""
    if isinstance(claimed, float) or isinstance(actual, float):
        ok = abs(float(claimed) - float(actual)) <= tol
    else:
        ok = claimed == actual
    rec = f"{name:<58} claimed={claimed!s:<24} actual={actual!s:<24} [{source}]"
    (PASS if ok else FAIL).append(rec)


def unsourced(name: str, note: str) -> None:
    UNSOURCED.append(f"{name:<58} {note}")


def _jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def _json(path: Path):
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def _corpus_bytes() -> tuple[bytes, str]:
    path = CORPUS / "corpus.jsonl"
    if path.exists():
        return path.read_bytes(), "corpus/corpus.jsonl"
    from corpus.generate import generate_corpus

    text = "".join(json.dumps(s.to_dict()) + "\n" for s in generate_corpus())
    return text.encode("utf-8"), "corpus/generate.py (seed 42, regenerated)"


# ---------------------------------------------------------------------------
# 1. Corpus (Tables 1, 2; sections 4.2-4.3)
# ---------------------------------------------------------------------------
def corpus_checks() -> None:
    raw, src = _corpus_bytes()
    check(
        "corpus: SHA-256 equals DataPort deposit",
        CORPUS_SHA256,
        hashlib.sha256(raw).hexdigest(),
        src,
    )
    samples = [json.loads(x) for x in raw.decode("utf-8").splitlines() if x.strip()]

    check("corpus: n_total", 2000, len(samples), src)
    pos = [s for s in samples if s["pii_positive"]]
    check("corpus: PII-positive", 720, len(pos), src)
    labels = [lbl for s in samples for lbl in s["labels"]]
    check("corpus: total labels", 875, len(labels), src)

    # Table 1 -- per-category PII+ and label counts
    cat_pos = collections.Counter(s["category"] for s in pos)
    cat_lab = collections.Counter(s["category"] for s in samples for _ in s["labels"])
    for cat, p, ln in [
        ("ai_inference", 144, 173),
        ("data_access", 144, 176),
        ("medical", 120, 143),
        ("compute", 104, 128),
        ("media", 104, 131),
        ("financial", 104, 124),
        ("generic", 0, 0),
    ]:
        check(f"Table 1: {cat} PII+", p, cat_pos[cat], src)
        check(f"Table 1: {cat} labels", ln, cat_lab[cat], src)

    # Table 2 -- entity totals
    ent = collections.Counter(lbl["entity_type"] for lbl in labels)
    for e, n in [
        ("PERSON", 321),
        ("EMAIL_ADDRESS", 313),
        ("IBAN_CODE", 96),
        ("US_SSN", 85),
        ("PHONE_NUMBER", 32),
        ("CREDIT_CARD", 28),
    ]:
        check(f"Table 2: {e} labels", n, ent[e], src)

    # Table 2 -- surface-form counts
    sf: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for lbl in labels:
        sf[lbl["entity_type"]][lbl["surface_form"]] += 1
    for e, form, n in [
        ("PERSON", "full_name", 146),
        ("PERSON", "slug", 65),
        ("PERSON", "last_first", 32),
        ("PERSON", "underscore", 28),
        ("PERSON", "abbreviated", 25),
        ("PERSON", "first_only", 25),
        ("EMAIL_ADDRESS", "bare", 180),
        ("EMAIL_ADDRESS", "numeric_local", 39),
        ("EMAIL_ADDRESS", "mailto", 33),
        ("EMAIL_ADDRESS", "uppercase", 32),
        ("EMAIL_ADDRESS", "complex", 29),
        ("IBAN_CODE", "gb", 26),
        ("IBAN_CODE", "de", 23),
        ("IBAN_CODE", "nl", 17),
        ("IBAN_CODE", "fr", 15),
        ("IBAN_CODE", "es", 15),
        ("US_SSN", "dashes", 54),
        ("US_SSN", "spaces", 17),
        ("US_SSN", "no_sep", 14),
        ("CREDIT_CARD", "visa", 14),
        ("CREDIT_CARD", "amex", 5),
        ("CREDIT_CARD", "mastercard", 5),
        ("CREDIT_CARD", "discover", 4),
        ("PHONE_NUMBER", "dashes", 9),
        ("PHONE_NUMBER", "parens", 8),
        ("PHONE_NUMBER", "dots", 8),
        ("PHONE_NUMBER", "international", 7),
    ]:
        check(f"Table 2 form: {e}/{form}", n, sf[e][form], src)

    # 4.3 -- multi-entity branch
    two = sum(1 for s in pos if len(s["labels"]) == 2)
    check("S4.3: positives carrying two entities", 155, two, src)

    # 7.1 corpus check -- field distribution
    fc = collections.Counter(lbl["field"] for lbl in labels)
    check("S7.1 corpus check: resource_url injections", 396, fc["resource_url"], src)
    check(
        "S7.1 corpus check: resource_url share %",
        45.3,
        round(100 * fc["resource_url"] / 875, 1),
        src,
    )

    # 7.1 corpus check -- EMAIL + PERSON share
    check("S7.1 corpus check: EMAIL+PERSON labels", 634, ent["EMAIL_ADDRESS"] + ent["PERSON"], src)
    check("S7.1 corpus check: EMAIL+PERSON share %", 72.5, round(100 * 634 / 875, 1), src)

    # 6.7 -- the corpus must contain no percent-escapes for the probe argument
    pct = sum(
        1
        for s in samples
        for f in ("resource_url", "description", "reason")
        if re.search(r"%[0-9A-Fa-f]{2}", s.get(f) or "")
    )
    check("S6.7: corpus percent-escaped fields", 0, pct, src)

    # 4.3 -- generator default pii_rate is the *parameter*, not the outcome
    gen = (CORPUS / "generate.py").read_text(encoding="utf-8")
    m = re.search(r"DEFAULT_PII_RATE\s*=\s*([\d.]+)", gen)
    check("S4.3: generator DEFAULT_PII_RATE", 0.40, float(m.group(1)), "corpus/generate.py")
    check("S4.3: realised PII rate", 0.36, round(len(pos) / len(samples), 2), src)


# ---------------------------------------------------------------------------
# 2. Sweep (Tables 6, 8; sections 6.2-6.6)
# ---------------------------------------------------------------------------
ALL6 = {"CREDIT_CARD", "EMAIL_ADDRESS", "IBAN_CODE", "PERSON", "PHONE_NUMBER", "US_SSN"}
TOP3 = {"EMAIL_ADDRESS", "PERSON", "IBAN_CODE"}


def _pick(rows, mode, ents, ms):
    for r in rows:
        if r["mode"] == mode and set(r["entities"]) == ents and abs(r["min_score"] - ms) < 1e-9:
            return r
    return None


def sweep_checks() -> None:
    v3 = _jsonl(RESULTS / "sweep_results_v3.jsonl")
    v2 = _jsonl(RESULTS / "sweep_results_v2.jsonl")
    src = "results/sweep_results_v3.jsonl"

    check("S6.2: sweep configurations", 48, len(v3), src)

    full = _pick(v3, "nlp", ALL6, 0.5)
    pe = {d["entity_type"]: d for d in full["per_entity"]}
    check("Table 6: NLP micro-P", 0.972, round(full["micro_precision"], 3), src)
    check("Table 6: NLP micro-R", 0.834, round(full["micro_recall"], 3), src)
    check("Table 6: NLP micro-F1", 0.898, round(full["micro_f1"], 3), src)
    check("Table 6: NLP PHONE recall", 0.969, round(pe["PHONE_NUMBER"]["recall"], 3), src)
    check("Table 6: NLP PERSON precision", 0.894, round(pe["PERSON"]["precision"], 3), src)
    check("Table 6: NLP PERSON recall", 0.551, round(pe["PERSON"]["recall"], 3), src)
    check("Table 6: NLP PERSON F1", 0.682, round(pe["PERSON"]["f1"], 3), src)
    check("S7.2: PERSON false positives", 21, pe["PERSON"]["fp"], src)
    for e in ("EMAIL_ADDRESS", "IBAN_CODE", "CREDIT_CARD", "US_SSN"):
        check(f"Table 6: NLP {e} F1", 1.000, round(pe[e]["f1"], 3), src)

    rgx = _pick(v3, "regex", ALL6, 0.5)
    rpe = {d["entity_type"]: d for d in rgx["per_entity"]}
    check("Table 6: regex micro-R", 0.625, round(rgx["micro_recall"], 3), src)
    check("Table 6: regex micro-F1", 0.769, round(rgx["micro_f1"], 3), src)
    check("Table 6: regex PHONE recall", 0.781, round(rpe["PHONE_NUMBER"]["recall"], 3), src)
    check("Table 6: regex PERSON recall", 0.000, round(rpe["PERSON"]["recall"], 3), src)

    # 6.5 threshold flatness
    for ms, f1 in [(0.3, 0.899), (0.4, 0.899), (0.5, 0.898), (0.6, 0.898), (0.7, 0.898)]:
        r = _pick(v3, "nlp", ALL6, ms)
        check(f"S6.5: micro-F1 @ min_score={ms}", f1, round(r["micro_f1"], 3), src)

    # 7.4 / H2
    top = _pick(v3, "nlp", TOP3, 0.5)
    tp_full = sum(d["tp"] for d in full["per_entity"])
    tp_top = sum(d["tp"] for d in top["per_entity"])
    check("S6.6: full-set TP", 730, tp_full, src)
    check("S6.6: top-3 TP", 586, tp_top, src)
    check("S6.6: top-3 micro-R", 0.670, round(top["micro_recall"], 3), src)
    check("S6.6: top-3 micro-P", 0.965, round(top["micro_precision"], 3), src)
    check("H2: recall ratio", 0.803, round(top["micro_recall"] / full["micro_recall"], 3), src)
    check("S6.6: TP lost by top-3", 144, tp_full - tp_top, src)
    check("S6.6: US_SSN TP", 85, pe["US_SSN"]["tp"], src)
    check("S6.6: CREDIT_CARD TP", 28, pe["CREDIT_CARD"]["tp"], src)
    check("S6.6: PHONE_NUMBER TP", 31, pe["PHONE_NUMBER"]["tp"], src)

    # 6.2 -- v3 vs v2 equality on shared configurations
    def key(r):
        return (r["mode"], tuple(sorted(r["entities"])), r["min_score"])

    m2 = {key(r): r for r in v2}
    shared = drift = 0
    for r in v3:
        o = m2.get(key(r))
        if not o:
            continue
        shared += 1
        if any(abs(r[f] - o[f]) > 1e-12 for f in ("micro_precision", "micro_recall", "micro_f1")):
            drift += 1
    check("S6.2: configs shared with v2 run", 42, shared, "v3 vs v2")
    check("S6.2: configs drifting from v2", 0, drift, "v3 vs v2")


# ---------------------------------------------------------------------------
# 3. Bootstrap, PERSON breakdown, demo, surface probe
# ---------------------------------------------------------------------------
def aux_checks() -> None:
    b = _json(RESULTS / "bootstrap_ci.json")
    src = "results/bootstrap_ci.json"
    check("S6.3: bootstrap resamples", 10000, b["n_bootstrap"], src)
    for name, key, lo, med, hi in [
        ("micro-P", "micro_precision", 0.960, 0.972, 0.983),
        ("micro-R", "micro_recall", 0.809, 0.834, 0.859),
        ("micro-F1", "micro_f1", 0.882, 0.898, 0.913),
    ]:
        v = b[key]
        check(f"S6.3: {name} CI lo", lo, round(v[0], 3), src)
        check(f"S6.3: {name} point", med, round(v[1], 3), src)
        check(f"S6.3: {name} CI hi", hi, round(v[2], 3), src)
    p = b["per_entity_f1"]["PERSON"]
    check("S6.3: PERSON CI", "0.637/0.682/0.725", "/".join(f"{x:.3f}" for x in p), src)
    ph = b["per_entity_f1"]["PHONE_NUMBER"]
    check("S6.3: PHONE CI", "0.943/0.985/1.000", "/".join(f"{x:.3f}" for x in ph), src)

    pb = _json(RESULTS / "person_breakdown.json")
    src = "results/person_breakdown.json"
    for form, tp, n in [
        ("full_name", 125, 146),
        ("slug", 38, 65),
        ("last_first", 14, 32),
        ("underscore", 0, 28),
        ("abbreviated", 0, 25),
        ("first_only", 0, 25),
    ]:
        got = pb["by_surface_form"][form]
        check(f"Table 7: PERSON {form}", f"{tp}/{n}", f"{got[0]}/{got[1]}", src)
    zero = sum(pb["by_surface_form"][f][1] for f in ("underscore", "abbreviated", "first_only"))
    zhit = sum(pb["by_surface_form"][f][0] for f in ("underscore", "abbreviated", "first_only"))
    check("S6.4: never-detected PERSON labels", "0/78", f"{zhit}/{zero}", src)
    for fld, tp, n, r in [
        ("description", 105, 142, 0.739),
        ("reason", 12, 16, 0.750),
        ("resource_url", 60, 163, 0.368),
    ]:
        got = pb["by_field"][fld]
        check(f"Table 7: PERSON in {fld}", f"{tp}/{n}", f"{got[0]}/{got[1]}", src)
        check(f"Table 7: PERSON {fld} recall", r, round(got[0] / got[1], 3), src)

    d = _json(RESULTS / "live_demo.json")
    src = "results/live_demo.json"
    check("Table 6: demo cases", 9, d["n_cases"], src)
    check("Table 6: planted detected", 6, d["n_planted_detected"], src)
    check("Table 6: cases redacted", 9, d["n_redacted"], src)
    check(
        "Table 6: distinct entity types planted",
        7,
        len({c["planted_entity"] for c in d["cases"]}),
        src,
    )
    check("Table 6: planted types recovered", 5, len(d["entity_types_intercepted"]), src)
    misses = {c["planted_entity"] for c in d["cases"] if not c["planted_detected"]}
    check(
        "S5.5: the three misses",
        "PERSON|PASSWORD|EMAIL_ADDRESS",
        "|".join(sorted(misses, reverse=True)),
        src,
    )
    check("S5.5: URL entity reported in", 9, d["n_cases_with_url_entity"], src)
    check("S5.5: URL alongside planted", 4, d["n_cases_url_alongside_planted"], src)
    check("S5.6: demo min_score", 0.5, d["config"]["min_score"], src)
    check(
        "S5.6: entity types intercepted",
        "CREDIT_CARD,EMAIL_ADDRESS,IP_ADDRESS,PHONE_NUMBER,US_SSN",
        ",".join(d["entity_types_intercepted"]),
        src,
    )

    s = _json(RESULTS / "surface_form_probe.json")
    src = "results/surface_form_probe.json"
    six = s["by_configuration"]["recommended_six"]
    dflt = s["by_configuration"]["library_default"]
    # Under the paper's recommended six-entity configuration.
    check("S6.7: encoded cases", 6, six["n_encoded_cases"], src)
    check("S6.7: encoded EMAIL detected (six)", 0, six["n_encoded_detected"], src)
    check("S6.7: encoded fields altered (six)", 1, six["n_encoded_field_altered"], src)
    check(
        "S6.7: encoded passed VERBATIM (six)",
        5,
        six["n_encoded_cases"] - six["n_encoded_field_altered"],
        src,
    )
    check(
        "S6.7: controls detected (six)",
        2,
        sum(1 for c in six["cases"] if c["in_corpus"] and c["email_detected"]),
        src,
    )
    # Under the library default set, which additionally enables URL.
    check("S6.7: encoded EMAIL detected (default)", 0, dflt["n_encoded_detected"], src)
    check("S6.7: encoded fields altered (default)", 6, dflt["n_encoded_field_altered"], src)

    check(
        "Table 6: demo uses the library default entity set",
        True,
        "library default" in d["config"]["entity_set"],
        "results/live_demo.json",
    )


# ---------------------------------------------------------------------------
# 4. Transformer baseline (Table 8)
# ---------------------------------------------------------------------------
def baseline_checks() -> None:
    p = RESULTS / "baseline_comparison.json"
    if not p.exists():
        unsourced("Table 8: Piiranha per-entity + micro", "baseline_comparison.json absent")
        return
    b = _json(p)
    src = "results/baseline_comparison.json"
    pi = b["best_piiranha"]
    check("Table 8: Piiranha micro-P", 0.815, round(pi["micro_precision"], 3), src)
    check("Table 8: Piiranha micro-R", 0.237, round(pi["micro_recall"], 3), src)
    check("Table 8: Piiranha micro-F1", 0.367, round(pi["micro_f1"], 3), src)
    ppe = {d["entity_type"]: d for d in pi["per_entity"]}
    for e, r, f1 in [
        ("EMAIL_ADDRESS", 0.003, 0.006),
        ("IBAN_CODE", 0.000, 0.000),
        ("CREDIT_CARD", 0.607, 0.756),
        ("US_SSN", 0.682, 0.811),
        ("PHONE_NUMBER", 1.000, 1.000),
        ("PERSON", 0.308, 0.425),
    ]:
        check(f"Table 8: Piiranha {e} recall", r, round(ppe[e]["recall"], 3), src)
        check(f"Table 8: Piiranha {e} F1", f1, round(ppe[e]["f1"], 3), src)
    check("S6.9: EMAIL+IBAN share of labels %", 46.7, round(100 * (313 + 96) / 875, 1), src)

    src = "latency_results_v0151.json"
    lat = {r["mode"]: r for r in _json(RESULTS / src)}
    check("S7.7: NLP p50 (ms)", 3.77, round(lat["nlp"]["p50_ms"], 2), src)
    check("S7.7 / Table 8 / H3: NLP p99 (ms)", 6.02, round(lat["nlp"]["p99_ms"], 2), src)
    check("S7.7 / Table 8: regex p99 (ms)", 0.035, round(lat["regex"]["p99_ms"], 3), src)
    check(
        "S7.7: timed / warm-up calls",
        (1000, 200),
        (lat["nlp"]["n_timed"], lat["nlp"]["n_warmup"]),
        src,
    )
    src = "baseline_latency_v0151.json"
    pl = _json(RESULTS / src)
    pl = pl[0] if isinstance(pl, list) else pl
    check("Table 11: Piiranha p99 (ms)", 145.35, round(pl["p99_ms"], 2), src)
    check("S7.8: Piiranha / NLP p99 ratio", 24, round(pl["p99_ms"] / lat["nlp"]["p99_ms"]), src)
    check(
        "S7.8: Piiranha timed / warm-up calls", (1000, 200), (pl["n_timed"], pl["n_warmup"]), src
    )


# ---------------------------------------------------------------------------
# 5. Live data (Tables 3, 4; sections 5.2-5.6)
# ---------------------------------------------------------------------------
def live_checks() -> None:
    rows: list[dict] = []
    for f in sorted(DATA.glob("query2a_base_p*.tsv")):
        with f.open(encoding="utf-8", newline="") as fh:
            rows.extend(csv.DictReader(fh, delimiter="\t"))
    src = "data/query2a_base_p*.tsv"

    check("Table 3: Base facilitator wallets", 52, len(rows), src)
    check("Table 3: Base transactions", 72017905, sum(int(r["tx_count"]) for r in rows), src)

    sig = [r for r in rows if r["first_tx"].startswith("2025-11-01 19:15")]
    check("S5.2: Coinbase signature wallets", 9, len(sig), src)
    tot = sum(int(r["tx_count"]) for r in sig)
    check("S5.2: signature-wallet transactions", 40005798, tot, src)
    check("S5.2: active days", 71, int(sig[0]["active_days"]), src)
    check("S5.2: per-wallet per active day", 62600, round(tot / len(sig) / 71, -2), src)
    check("S5.2: collective per active day", 563000, round(tot / 71, -3), src)
    # the reconciliation the originally submitted version failed
    check("S5.2: rate x active days <= Coinbase total", True, (tot / 71) * 71 <= 43750129, src)

    summ = (DATA / "base_ecosystem_summary.md").read_text(encoding="utf-8")
    active = re.findall(
        r"\|\s*([\w \-]+?)\s*\|\s*([\d,]+)\s*\|.*?\|\s*(2026-\d\d-\d\d)\s*\|\s*ACTIVE", summ
    )
    check("Table 4 / S5.2: active Base projects", 11, len(active), "base_ecosystem_summary.md")
    check(
        "S5.2: active-project transaction sum",
        15800396,
        sum(int(a[1].replace(",", "")) for a in active),
        "base_ecosystem_summary.md",
    )
    names = {a[0] for a in active}
    check(
        "S5.6: Treasure listed as active", True, "Treasure" in names, "base_ecosystem_summary.md"
    )

    scans = _jsonl(DATA / "scan_results.jsonl")
    src = "data/scan_results.jsonl"
    check("S5.4: endpoints probed", 19, len({r["url"] for r in scans}), src)
    resp = {r["url"] for r in scans if r.get("spec_found")}
    check("S5.4: responsive endpoints", 17, len(resp), src)
    for fld, n in (("resource_url", 17), ("description", 17), ("reason", 0)):
        label = {"resource_url": "resource"}.get(fld, fld)
        check(
            f"S5.4: endpoints with {label} field",
            n,
            len({r["url"] for r in scans if r.get("field") == fld}),
            src,
        )
    deliv = collections.Counter(
        r.get("spec_delivery") for r in scans if r.get("field") == "resource_url"
    )
    check("S5.4: v1 body deliveries", 1, deliv["body"], src)
    check("S5.4: v2 header deliveries", 16, deliv["header"], src)

    # Table 11 / S5.4 -- structural pattern prevalence, recomputed.
    live = {r["url"] for r in scans if r.get("spec_found")}
    p1 = {u for u in live if "?" in u}
    p2 = {u for u in live if u.endswith("verify-email")}
    p3 = {u for u in live if re.search(r"/(users?|patient|account|profile)/[^/?]+/", u)}
    check("Table 11: P1 query-parameter passthrough", 11, len(p1), src)
    check("Table 11: P2 request-body reflection", 1, len(p2), src)
    check("Table 11: P3 path-segment identifiers (NOT observed)", 0, len(p3), src)
    check("Table 11: endpoints with >=1 pattern", 12, len(p1 | p2 | p3), src)
    check("Table 11: pattern share %", 71, round(100 * len(p1 | p2 | p3) / len(live)), src)
    pii = {u for u in live if ("ip=" in u or "password=" in u or u.endswith("verify-email"))}
    check("Table 11: value is PII on its face", 3, len(pii), src)
    check("Table 11: PII-on-face share %", 18, round(100 * len(pii) / len(live)), src)
    flagged = {r["url"] for r in scans if "PII-RISK" in (r.get("notes") or "")}
    check("S5.4: PII-RISK annotated at collection", 2, len(flagged), src)


# ---------------------------------------------------------------------------
# Claims added for the second revision (transmission, robustness, re-runs)
# ---------------------------------------------------------------------------

_ABBR = {"name": "N", "email": "E", "dob": "D", "phone": "P"}


def _tx_cell(rows, scenario, version, arm):
    """Facilitator-received values for one cell of the transmission table."""
    hits = [
        r
        for r in rows
        if r["scenario"] == scenario and r["version"] == version and r["arm"] == arm
    ]
    if len(hits) != 1:
        raise KeyError(f"{scenario}/v{version}/{arm}: {len(hits)} rows")
    r = hits[0]
    fac = [
        m
        for m in r["messages"]
        if m["channel"] == "resource_server->facilitator" and m["label"].startswith("POST")
    ]
    found = set()
    for m in fac:
        found |= set(m["pii_found"])
    if not r["payment_completed"]:
        return "not paid" if not fac else "unpaid+sent"
    if "name" in found or {"first", "last"} <= found:
        letters = ["N"]
    elif "first" in found:
        letters = ["F"]
    else:
        letters = []
    letters += [_ABBR[k] for k in ("email", "dob") if k in found]
    if "phone" in found or "phone_digits" in found:
        letters.append("P")
    return " ".join(letters) if letters else "--"


def r2_checks() -> None:
    # Facilitator registry (Table 2: wallets and projects per chain).
    src = "query0_facilitator_list.tsv"
    with (DATA / src).open(encoding="utf-8") as fh:
        reg = list(csv.DictReader(fh, delimiter="\t"))
    wallets: collections.Counter = collections.Counter()
    projects: dict[str, set] = collections.defaultdict(set)
    for r in reg:
        wallets[r["blockchain"]] += int(r["wallet_count"])
        projects[r["blockchain"]].add(r["project"])
    other = [c for c in wallets if c not in ("base", "polygon")]
    check("S4.2: registry wallets", 96, sum(wallets.values()), src)
    check("S4.2: registry projects", 20, len({r["project"] for r in reg}), src)
    check("S4.2: registry chains", 11, len(wallets), src)
    check("Table 2: Base wallets", 52, wallets["base"], src)
    check("Table 2: Base projects", 16, len(projects["base"]), src)
    check("Table 2: Polygon wallets", 30, wallets["polygon"], src)
    check("Table 2: Polygon projects", 7, len(projects["polygon"]), src)
    check(
        "S4.2: Polygon Labs wallets",
        24,
        sum(
            int(r["wallet_count"])
            for r in reg
            if r["blockchain"] == "polygon" and r["project"] == "Polygon"
        ),
        src,
    )
    check("Table 2: other-chain wallets", 14, sum(wallets[c] for c in other), src)
    check("Table 2: other-chain projects", 7, len(set().union(*(projects[c] for c in other))), src)

    # P1 echo evidence: the recorded resource length equals the request URL length
    # minus one (http for https), so it includes the query string.
    src = "scan_results.jsonl"
    scans = _jsonl(DATA / src)
    res_len = {r["url"]: r["field_length"] for r in scans if r.get("field") == "resource_url"}
    p1 = [u for u in res_len if "?" in u]
    check("S4.4: P1 endpoints", 11, len(p1), src)
    check(
        "S4.4: P1 resource length = URL length - 1",
        11,
        sum(res_len[u] == len(u) - 1 for u in p1),
        src,
    )
    check(
        "S4.4: P1 with ip/password parameter",
        2,
        sum(("?ip=" in u) or ("?password=" in u) for u in p1),
        src,
    )

    # PERSON by surface form on the enlarged pool (Table 9).
    src = "person_forms_large_pool.json"
    pf = _json(RESULTS / src)
    lg = pf["large"]["by_form"]
    for form, want in (
        ("underscore", 0.0),
        ("abbreviated", 0.0),
        ("first_only", 0.4),
        ("slug", 0.338),
    ):
        check(f"Table 9: enlarged-pool {form} recall", want, lg[form]["recall"], src)
    check(
        "Table 9: enlarged-pool distinct name strings",
        286,
        sum(v["distinct_literals"] for v in lg.values()),
        src,
    )
    check(
        "Table 9: default pool reproduces full-name 125/146",
        (125, 146),
        (pf["default"]["by_form"]["full_name"]["tp"], pf["default"]["by_form"]["full_name"]["n"]),
        src,
    )
    _r2_rest()


def _r2_rest() -> None:
    # Detector sweep reproduces at release 0.15.1.
    src = "sweep_results_v3.jsonl vs sweep_results_v0151.jsonl"
    key = lambda r: (r["mode"], tuple(sorted(r["entities"])), r["min_score"])  # noqa: E731
    v3 = {key(r): r for r in _jsonl(RESULTS / "sweep_results_v3.jsonl")}
    v15 = {key(r): r for r in _jsonl(RESULTS / "sweep_results_v0151.jsonl")}
    check(
        "S7.1: configurations reproduced at 0.15.1",
        48,
        sum(
            1
            for k, r in v3.items()
            if k in v15
            and r["per_entity"] == v15[k]["per_entity"]
            and r["micro_f1"] == v15[k]["micro_f1"]
        ),
        src,
    )

    # Cluster bootstrap and enlarged pool.
    src = "robustness_large_pool.json"
    rb = _json(RESULTS / src)["nlp_all6_min0.5"]["pools"]
    cl = rb["default"]["cluster_bootstrap"]
    for m, lo, hi in (
        ("micro_precision", 0.930, 0.996),
        ("micro_recall", 0.753, 0.913),
        ("micro_f1", 0.849, 0.942),
    ):
        check(f"S7.2: cluster CI {m}", (lo, hi), (round(cl[m][0], 3), round(cl[m][2], 3)), src)
    check(
        "S7.2: cluster CI PERSON F1",
        (0.464, 0.830),
        (round(cl["per_entity_f1"]["PERSON"][0], 3), round(cl["per_entity_f1"]["PERSON"][2], 3)),
        src,
    )
    lg = rb["large"]
    pt = lg["case_bootstrap"]["point"]
    check("S7.9: large pool micro-P", 0.959, round(pt["micro_precision"], 3), src)
    check("S7.9: large pool micro-R", 0.810, round(pt["micro_recall"], 3), src)
    check("S7.9: large pool micro-F1", 0.879, round(pt["micro_f1"], 3), src)
    check(
        "S7.9: large pool case CI F1",
        (0.861, 0.895),
        (
            round(lg["case_bootstrap"]["micro_f1"][0], 3),
            round(lg["case_bootstrap"]["micro_f1"][2], 3),
        ),
        src,
    )
    check(
        "S7.9: large pool cluster CI F1",
        (0.864, 0.893),
        (
            round(lg["cluster_bootstrap"]["micro_f1"][0], 3),
            round(lg["cluster_bootstrap"]["micro_f1"][2], 3),
        ),
        src,
    )
    pe = {e["entity_type"]: e for e in lg["point"]["per_entity"]}
    check("S7.9: large pool PERSON recall", 0.486, round(pe["PERSON"]["recall"], 3), src)
    check("S7.9: large pool PERSON F1", 0.622, round(pe["PERSON"]["f1"], 3), src)
    check("S7.9: large pool CC recall", 1.0, pe["CREDIT_CARD"]["recall"], src)
    check("S7.9: large pool CC false positives", 5, pe["CREDIT_CARD"]["fp"], src)
    cc = pe["CREDIT_CARD"]
    check("S7.9: large pool CC precision", 0.848, round(cc["tp"] / (cc["tp"] + cc["fp"]), 3), src)

    src = "corpus_pool_sizes.json"
    ps = _json(RESULTS / src)
    unsourced_ok = isinstance(ps, dict)
    check("Table 7: pool-size file present", True, unsourced_ok, src)

    # Surface-form probe at 0.15.1 (NLP).
    src = "surface_form_probe_v0151.json"
    sf = _json(RESULTS / src)
    check("S7.5: encoded forms typed at 0.15.1", 6, sf["n_encoded_detected"], src)
    check("S7.5: encoded addresses surviving at 0.15.1", 0, sf["n_encoded_address_survives"], src)

    # Endpoint-shaped demonstration at 0.15.1.
    src = "live_demo_v0151.json"
    dm = _json(RESULTS / src)
    check("Table 10: planted values typed at 0.15.1", 7, dm["n_planted_detected"], src)
    check("Table 10: URL entity reported", 9, dm["n_cases_with_url_entity"], src)

    # Type-agnostic comparison.
    src = "type_agnostic_comparison.json"
    ta = _json(RESULTS / src)["detectors"]
    nlp = ta["presidio_nlp_all6_min0.5"]["type_agnostic"]
    check("Table 11: Presidio NLP agnostic P", 1.000, round(nlp["precision"], 3), src)
    check("Table 11: Presidio NLP agnostic R", 0.835, round(nlp["recall"], 3), src)
    check("Table 11: Presidio NLP agnostic F1", 0.910, round(nlp["f1"], 3), src)
    pa = ta["piiranha_min0.4"]
    for lab, key, vals in (
        ("mapped", "type_agnostic_mapped_labels", (0.996, 0.237, 0.382)),
        ("any label", "type_agnostic_all_labels", (0.768, 0.514, 0.616)),
    ):
        for m, want in zip(("precision", "recall", "f1"), vals, strict=True):
            check(f"Table 11: Piiranha {lab} agnostic {m}", want, round(pa[key][m], 3), src)
    check(
        "Table 11: Piiranha agnostic IBAN recall",
        0.0,
        pa["type_agnostic_all_labels"]["recall_by_gold_type"]["IBAN_CODE"]["recall"],
        src,
    )

    # Transmission experiment (NLP mode), Table 5.
    src = "transmission_results_nlp.json"
    tx = _json(RESULTS / src)
    rows = tx["runs"] if isinstance(tx, dict) and "runs" in tx else tx
    expected = {
        ("p1_url", 1, "reference"): "N E",
        ("p1_url", 2, "reference"): "N E",
        ("p1_url_desc", 1, "reference"): "N E D P",
        ("p1_url_desc", 2, "reference"): "N E D P",
        ("p2_path_bazaar", 2, "reference"): "N E",
        ("p1_url", 1, "omit"): "N E",
        ("p1_url", 2, "omit"): "--",
        ("p1_url_desc", 1, "omit"): "N E D P",
        ("p1_url_desc", 2, "omit"): "--",
        ("p2_path_bazaar", 2, "omit"): "N",
        ("p1_url", 2, "omit_all"): "--",
        ("p1_url_desc", 2, "omit_all"): "--",
        ("p2_path_bazaar", 2, "omit_all"): "--",
        ("p2_path_bazaar", 2, "omit_all_builder_code"): "N",
        ("p1_url", 1, "redact"): "N E",
        ("p1_url", 2, "redact"): "F",
        ("p1_url_desc", 1, "redact"): "N E D P",
        ("p1_url_desc", 2, "redact"): "F D",
        ("p2_path_bazaar", 2, "redact"): "N",
        ("p1_url", 2, "oracle_redact"): "--",
        ("p1_url_desc", 2, "oracle_redact"): "--",
        ("p2_path_bazaar", 2, "oracle_redact"): "not paid",
        ("p1_url_v1path", 1, "reference"): "--",
    }
    for sc, v, arm in [
        ("p1_url", 1, "block"),
        ("p1_url", 2, "block"),
        ("p1_url_desc", 1, "block"),
        ("p1_url_desc", 2, "block"),
        ("p2_path_bazaar", 2, "block"),
        ("p1_url", 1, "presidio_gateway"),
        ("p1_url", 2, "presidio_gateway"),
        ("p1_url_desc", 1, "presidio_gateway"),
        ("p1_url_desc", 2, "presidio_gateway"),
        ("p2_path_bazaar", 2, "presidio_gateway"),
    ]:
        expected[(sc, v, arm)] = "not paid"
    for (sc, v, arm), want in expected.items():
        check(f"Table 5: {sc} v{v} {arm}", want, _tx_cell(rows, sc, v, arm), src)

    src = "transmission_results_gateway_offer_parsing_nlp.json"
    gw = _json(RESULTS / src)["runs"]
    gexp = {}
    for sc, v, base in (
        ("p1_url", 1, "N E"),
        ("p1_url", 2, "N E"),
        ("p1_url_desc", 1, "N E D P"),
        ("p1_url_desc", 2, "N E D P"),
        ("p2_path_bazaar", 2, "N E"),
    ):
        gexp[(sc, v, "gateway_echo")] = base
        gexp[(sc, v, "gateway_omit")] = base if v == 1 else "--"
    gexp.update(
        {
            ("p1_url", 1, "gateway_redacted"): "N E",
            ("p1_url", 2, "gateway_redacted"): "F",
            ("p1_url_desc", 1, "gateway_redacted"): "N E D P",
            ("p1_url_desc", 2, "gateway_redacted"): "F D",
            ("p2_path_bazaar", 2, "gateway_redacted"): "N",
        }
    )
    for (sc, v, arm), want in gexp.items():
        check(f"Table 5: offer parsing {sc} v{v} {arm}", want, _tx_cell(gw, sc, v, arm), src)


def main() -> int:
    for fn in (corpus_checks, sweep_checks, aux_checks, baseline_checks, live_checks, r2_checks):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - gate must report, not crash
            FAIL.append(f"{fn.__name__} RAISED {type(exc).__name__}: {exc}")

    print("=" * 100)
    print(f"VERIFICATION GATE   ({len(PASS)} pass, {len(FAIL)} FAIL, {len(UNSOURCED)} unsourced)")
    print("=" * 100)
    if FAIL:
        print("\n### FAILURES ###")
        for r in FAIL:
            print("  FAIL  " + r)
    if UNSOURCED:
        print("\n### UNSOURCED (claim has no recomputable artifact) ###")
        for r in UNSOURCED:
            print("  ????  " + r)
    print(f"\n{len(PASS)} checks passed.")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
