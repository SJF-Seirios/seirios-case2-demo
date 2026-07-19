#!/usr/bin/env python3
"""
run_tests.py — ThreatLedger Compliance Report Generator
Python 3.12+ stdlib only. No external dependencies.

Scans generated JUnit 5 test files, simulates pass/fail based on guard
presence (covered = PASS, missing stub = FAIL), calculates a weighted
compliance score, writes references/sample_report.json, and prints a
human-readable summary.

Usage:
    python3 run_tests.py [--test-dir <path>] [--report-out <path>]
                         [--threshold <0-100>]

CI integration:
  - Exits 1 immediately if any HIGH/BLOCKER or UNACCEPTABLE/HIGH threat
    has no guard (independent of score — Fix 3).
  - Exits 1 if estimatedComplianceScore < threshold (default: 100).
  - FAILS CLOSED if scan_result.json is missing (Fix 5).
"""

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SKILL_ROOT   = Path(__file__).resolve().parent.parent
MAPPING_FILE = SKILL_ROOT / "threat_mapping.json"
SCAN_RESULT  = SKILL_ROOT / "scan_result.json"
DEFAULT_TEST_DIR = (
    SKILL_ROOT
    / "examples/sample_project/src/test/java/com/threatledger/compliance"
)
DEFAULT_REPORT = SKILL_ROOT / "references" / "sample_report.json"

# Scoring weights (per missing threat) — do NOT change without DPO sign-off
BLOCKER_PENALTY      = 5
UNACCEPTABLE_PENALTY = 4
ON_CHAIN_PENALTY     = 2

# Default threshold — 100 for HIGH-risk systems; pass --threshold 80 for others
DEFAULT_THRESHOLD = 100

# Fix 3: high-risk classification sets
HIGH_RISK_GDPR  = {"BLOCKER", "HIGH"}
HIGH_RISK_AIACT = {"UNACCEPTABLE", "HIGH"}


# ── Fix 5: fail-closed scan result loader ────────────────────────────────────

def load_scan_result() -> dict:
    """
    Load scan_result.json produced by scan_repo.py (and optionally analyze_paths.py).
    Exits 1 immediately if the file does not exist — never returns None.
    This enforces pipeline order: scan_repo.py MUST run before run_tests.py.
    """
    if not SCAN_RESULT.exists():
        print(
            f"ERROR: scan_result.json not found at {SCAN_RESULT}\n"
            f"       scan_repo.py must run before run_tests.py",
            file=sys.stderr,
        )
        sys.exit(1)
    with open(SCAN_RESULT, encoding="utf-8") as f:
        return json.load(f)


# ─────────────────────────────────────────────────────────────────────────────

def load_threat_mapping() -> dict[str, dict]:
    with open(MAPPING_FILE, encoding="utf-8") as f:
        data = json.load(f)
    return {t["id"]: t for t in data["threats"]}


def classify_test_file(path: Path) -> str:
    """
    Return 'pass' if the test file contains assertThrows/assertDoesNotThrow,
    'fail' if it contains only fail() stubs.
    """
    source = path.read_text(encoding="utf-8", errors="replace")
    if re.search(r'\bfail\s*\(', source) and not re.search(
        r'\bassertThrows\b|\bassertDoesNotThrow\b', source
    ):
        return "fail"
    return "pass"


def count_test_methods(path: Path) -> int:
    source = path.read_text(encoding="utf-8", errors="replace")
    return len(re.findall(r'@Test', source))


def extract_tid_from_filename(filename: str) -> str | None:
    """ComplianceGuard_T019_Test.java → T-019"""
    m = re.search(r'T(\d+)', filename)
    if m:
        return f"T-{m.group(1).zfill(3)}"
    return None


def calculate_score(
    threat_map: dict[str, dict],
    covered_ids: set[str],
    missing_ids: set[str],
) -> int:
    score = 100
    for tid in missing_ids:
        threat  = threat_map.get(tid, {})
        gdpr    = threat.get("gdprRisk", "NONE")
        aiact   = threat.get("aiActRisk", "NONE")
        req_log = threat.get("requiresOnChainLog", False)

        if gdpr == "BLOCKER":
            score -= BLOCKER_PENALTY
        if aiact == "UNACCEPTABLE":
            score -= UNACCEPTABLE_PENALTY
        if req_log:
            score -= ON_CHAIN_PENALTY

    return max(0, score)


# ── Fix 3: high-risk blocker detection ───────────────────────────────────────

def find_high_risk_missing(
    threat_map: dict[str, dict],
    missing_ids: set[str],
) -> list[dict]:
    """
    Return threats in missing_ids where gdprRisk in HIGH_RISK_GDPR
    OR aiActRisk in HIGH_RISK_AIACT.
    These trigger an immediate hard-fail independent of the overall score.
    """
    blockers = []
    for tid in sorted(missing_ids):
        t     = threat_map.get(tid, {})
        gdpr  = t.get("gdprRisk", "NONE")
        aiact = t.get("aiActRisk", "NONE")
        if gdpr in HIGH_RISK_GDPR or aiact in HIGH_RISK_AIACT:
            blockers.append({
                "id":             tid,
                "title":          t.get("title", ""),
                "gdprRisk":       gdpr,
                "aiActRisk":      aiact,
                "gdprArticles":   t.get("regulationRefs", {}).get("gdprArticles", []),
                "aiActProvision": t.get("regulationRefs", {}).get("aiActProvision", ""),
                "note":           t.get("missingGuardNote", ""),
            })
    return blockers

# ─────────────────────────────────────────────────────────────────────────────


def build_auditor_notes(threat_map: dict, missing_ids: set[str]) -> list[str]:
    notes = []
    gdpr_order = {"BLOCKER": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}
    ai_order   = {"UNACCEPTABLE": 3, "HIGH": 2, "LIMITED": 1, "NONE": 0}

    missing_sorted = sorted(
        missing_ids,
        key=lambda tid: (
            gdpr_order.get(threat_map.get(tid, {}).get("gdprRisk", "NONE"), 0),
            ai_order.get(threat_map.get(tid, {}).get("aiActRisk", "NONE"), 0),
        ),
        reverse=True,
    )

    for tid in missing_sorted:
        t     = threat_map.get(tid, {})
        arts  = ", ".join(t.get("regulationRefs", {}).get("gdprArticles", []))
        prov  = t.get("regulationRefs", {}).get("aiActProvision", "")
        title = t.get("title", tid)
        gdpr  = t.get("gdprRisk", "?")
        aiact = t.get("aiActRisk", "?")
        notes.append(
            f"{tid} ({title}): gdprRisk={gdpr}, aiActRisk={aiact} — "
            f"missing guard violates {arts}; {prov}"
        )

    return notes


def parse_args(argv: list[str]) -> tuple[Path, Path, int]:
    test_dir   = DEFAULT_TEST_DIR
    report_out = DEFAULT_REPORT
    threshold  = DEFAULT_THRESHOLD

    i = 0
    while i < len(argv):
        if argv[i] == "--test-dir" and i + 1 < len(argv):
            test_dir = Path(argv[i + 1])
            i += 2
        elif argv[i] == "--report-out" and i + 1 < len(argv):
            report_out = Path(argv[i + 1])
            i += 2
        elif argv[i] == "--threshold" and i + 1 < len(argv):
            try:
                threshold = int(argv[i + 1])
                if not 0 <= threshold <= 100:
                    raise ValueError
            except ValueError:
                print(f"ERROR: --threshold must be an integer 0-100", file=sys.stderr)
                sys.exit(1)
            i += 2
        else:
            i += 1

    return test_dir, report_out, threshold


def main():
    test_dir, report_out, ci_threshold = parse_args(sys.argv[1:])

    # Fix 5: fail-closed — scan_result.json must exist before proceeding
    scan_data = load_scan_result()   # exits 1 if missing
    tier2_data  = scan_data.get("tier2")   # present only if analyze_paths.py ran
    tier3_data  = scan_data.get("tier3")   # present only if detect_bypasses.py ran
    tier15_data = scan_data.get("tier15")  # present only if verify_calls.py ran

    # Tier 1.5: warn when AST verification downgraded any text-scan false positives
    if tier15_data and tier15_data.get("threatsDowngraded", 0) > 0:
        n          = tier15_data["threatsDowngraded"]
        downgraded = tier15_data.get("downgradedThreats", [])
        print(f"⚠  Tier 1.5 detected {n} text-scan false positive(s):", file=sys.stderr)
        print(
            "   The following threats were counted as covered by text scan\n"
            "   but are NOT confirmed as real method calls in the AST:",
            file=sys.stderr,
        )
        for d in downgraded:
            print(f"   • {d['id']} {d['guardMethod']}", file=sys.stderr)
        print(
            "   These threats have been reclassified as MISSING and are\n"
            "   included in the compliance score calculation below.",
            file=sys.stderr,
        )
        print(file=sys.stderr)

    try:
        threat_map = load_threat_mapping()
    except FileNotFoundError:
        print("ERROR: threat_mapping.json not found", file=sys.stderr)
        sys.exit(1)

    # If generate_tests hasn't been run yet, run it now
    if not test_dir.exists() or not any(test_dir.glob("*.java")):
        print("No test files found — running generate_tests.py...", file=sys.stderr)
        import subprocess, os
        gen_script = Path(__file__).parent / "generate_tests.py"
        result = subprocess.run(
            [sys.executable, str(gen_script)],
            capture_output=True, text=True, cwd=os.getcwd(),
        )
        if result.returncode != 0:
            print(f"ERROR running generate_tests.py:\n{result.stderr}", file=sys.stderr)
            sys.exit(1)
        print(result.stdout, file=sys.stderr)

    test_files = sorted(test_dir.glob("ComplianceGuard_T*_Test.java"))
    if not test_files:
        print(
            f"ERROR: No ComplianceGuard_T*_Test.java files found in {test_dir}",
            file=sys.stderr,
        )
        sys.exit(1)

    passed_tids  = set()
    failed_tids  = set()
    total_tests  = 0
    test_results = []

    for tf in test_files:
        tid     = extract_tid_from_filename(tf.name)
        status  = classify_test_file(tf)
        n_tests = count_test_methods(tf)
        total_tests += n_tests

        entry = {
            "file":     tf.name,
            "threatId": tid,
            "status":   status,
            "tests":    n_tests,
        }

        if status == "pass":
            passed_tids.add(tid)
            entry["result"] = "PASS"
        else:
            failed_tids.add(tid)
            entry["result"] = "FAIL"
            if tid:
                t = threat_map.get(tid, {})
                entry["note"] = t.get("missingGuardNote", f"No guard for {tid}")

        test_results.append(entry)

    all_tids    = set(threat_map.keys())
    covered_ids = passed_tids
    missing_ids = all_tids - covered_ids

    score         = calculate_score(threat_map, covered_ids, missing_ids)
    auditor_notes = build_auditor_notes(threat_map, missing_ids)

    # Fix 3: identify high-risk threats with missing guards
    high_risk_blockers = find_high_risk_missing(threat_map, missing_ids)

    # Build missing threat detail list
    missing_detail = []
    for tid in sorted(missing_ids):
        t = threat_map.get(tid, {})
        missing_detail.append({
            "id":             tid,
            "title":          t.get("title", ""),
            "gdprRisk":       t.get("gdprRisk", ""),
            "aiActRisk":      t.get("aiActRisk", ""),
            "gdprArticles":   t.get("regulationRefs", {}).get("gdprArticles", []),
            "aiActProvision": t.get("regulationRefs", {}).get("aiActProvision", ""),
            "note":           t.get("missingGuardNote", ""),
        })

    report = {
        "timestamp":                datetime.now(timezone.utc).isoformat(),
        "projectScanned":           str(test_dir.parent.parent.parent.parent.parent.parent),
        "totalThreats":             len(threat_map),
        "testFilesGenerated":       len(test_files),
        "testStubsTotal":           total_tests,
        "threatsCovered":           sorted(covered_ids),
        "threatsPassCount":         len(covered_ids),
        "threatsFailCount":         len(failed_tids),
        "threatsMissing":           missing_detail,
        # Fix 3: new field — threats that trigger immediate hard-fail
        "highRiskBlockers":         high_risk_blockers,
        "estimatedComplianceScore": score,
        "ciThreshold":              ci_threshold,
        "auditorNotes":             auditor_notes,
        "testResults":              test_results,
        "scoringWeights": {
            "blockerPenalty":        BLOCKER_PENALTY,
            "unacceptablePenalty":   UNACCEPTABLE_PENALTY,
            "onChainMissingPenalty": ON_CHAIN_PENALTY,
        },
    }

    # Tier 2 summary — present only when analyze_paths.py has run
    if tier2_data:
        report["tier2Summary"] = {
            "entryPointsFound":        tier2_data.get("entryPointsFound", 0),
            "entryPointsFullyCovered": tier2_data.get("entryPointsFullyCovered", 0),
            "pathGapsCount":           len(tier2_data.get("pathGaps", [])),
            "tier2Score":              tier2_data.get("tier2Score", 100),
            "tier2Passed":             tier2_data.get("tier2Passed", True),
        }

    # Tier 3 summary — present only when detect_bypasses.py has run
    if tier3_data:
        report["tier3Summary"] = {
            "filesAnalysed":      tier3_data.get("filesAnalysed", 0),
            "bypassesFound":      tier3_data.get("bypassesFound", 0),
            "criticalBypassCount": tier3_data.get("criticalBypassCount", 0),
            "highBypassCount":    tier3_data.get("highBypassCount", 0),
            "tier3Score":         tier3_data.get("tier3Score", 100),
            "tier3Passed":        tier3_data.get("tier3Passed", True),
        }

    # Write report before any exit so auditors always get a file
    report_out.parent.mkdir(parents=True, exist_ok=True)
    with open(report_out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    # ── Human-readable summary ────────────────────────────────────────────────
    bar = "━" * 60
    print(bar)
    print("ThreatLedger Compliance Test Report")
    print(bar)
    print(f"Timestamp          : {report['timestamp']}")
    print(f"Test files scanned : {len(test_files)}")
    print(f"Total @Test methods: {total_tests}")
    print()
    print(f"Threats covered    : {len(covered_ids)}/{len(threat_map)}")
    print(f"Threats failing    : {len(failed_tids)}/{len(threat_map)}")
    print(f"Threats missing    : {len(missing_detail)}/{len(threat_map)}")
    if high_risk_blockers:
        print(f"HIGH-RISK MISSING  : {len(high_risk_blockers)} (HARD FAIL — see below)")
    print()

    print("Test Results:")
    for r in test_results:
        icon = "✓" if r["result"] == "PASS" else "✗"
        tid  = r.get("threatId", "?")
        t    = threat_map.get(tid, {})
        gdpr = t.get("gdprRisk", "?")
        ai   = t.get("aiActRisk", "?")
        print(
            f"  {icon} {tid:7s} gdprRisk={gdpr:<8} aiActRisk={ai:<14} "
            f"{r['result']:4s} ({r['tests']} test(s))"
        )

    print()
    print(bar)
    score_icon = "✅" if score >= ci_threshold else "❌"
    print(f"{score_icon}  Estimated Compliance Score: {score}/100")
    print(f"   CI threshold: {ci_threshold} (fail if score < {ci_threshold})")

    if auditor_notes:
        print()
        print("Auditor Notes (compliance gaps):")
        for note in auditor_notes:
            print(f"  • {note}")

    # ── Tier 2 summary (when analyze_paths.py has run) ────────────────────────
    if tier2_data:
        t2 = report["tier2Summary"]
        print()
        print(bar)
        t2_icon = "✅" if t2["tier2Passed"] else "⚠️ "
        print(f"{t2_icon} Tier 2 Path Analysis Score: {t2['tier2Score']}/100")
        print(
            f"   Entry points fully covered: "
            f"{t2['entryPointsFullyCovered']}/{t2['entryPointsFound']}"
        )
        gaps = tier2_data.get("pathGaps", [])
        if gaps:
            print(f"   Path gaps ({len(gaps)}):")
            for g in gaps:
                print(
                    f"     ⚠  {g['threatId']} [{g['gdprRisk']}/{g['aiActRisk']}] "
                    f"{g['entryPoint']} → missing {g['missingGuard']}"
                )
        else:
            print("   No path gaps — all entry points fully guarded.")

    # ── Tier 3 summary (when detect_bypasses.py has run) ─────────────────────
    if tier3_data:
        t3 = report["tier3Summary"]
        print()
        print(bar)
        t3_icon = "✅" if t3["tier3Passed"] else "❌"
        print(f"{t3_icon} Tier 3 Bypass Detection Score: {t3['tier3Score']}/100")
        print(
            f"   Bypasses found: {t3['bypassesFound']} "
            f"({t3['criticalBypassCount']} critical, {t3['highBypassCount']} high)"
        )
        bypasses = tier3_data.get("bypasses", [])
        if bypasses:
            print(f"   Bypass details:")
            for b in bypasses:
                sev  = b.get("severity", "?")
                pat  = b.get("pattern", "?")
                cls  = b.get("className", "?")
                mth  = b.get("methodName", "?")
                ln   = b.get("line", "?")
                tid  = b.get("threatId", "?")
                gdpr = b.get("gdprRisk", "?")
                aact = b.get("aiActRisk", "?")
                icon = "❌" if sev == "CRITICAL" else ("⚠️ " if sev == "HIGH" else "•")
                print(
                    f"     {icon} [{sev}] {pat} — {cls}.{mth}:{ln} "
                    f"({tid} {gdpr}/{aact})"
                )
        else:
            print("   No bypass patterns detected.")

    print(f"\nReport written to: {report_out}")

    # ── Fix 3: hard-fail on any missing HIGH/BLOCKER threat ──────────────────
    # This check is INDEPENDENT of the overall score. Even a score of 99/100
    # will be rejected if a BLOCKER or HIGH-risk guard is absent.
    if high_risk_blockers:
        print(
            f"\n❌ HARD FAIL: {len(high_risk_blockers)} HIGH-risk or BLOCKER threat(s) "
            f"have no compliance guard. This is a mandatory fix regardless of overall score.",
            file=sys.stderr,
        )
        print("Missing high-risk guards:", file=sys.stderr)
        for b in high_risk_blockers:
            arts = ", ".join(b["gdprArticles"])
            print(
                f"  • {b['id']} ({b['title']}): "
                f"gdprRisk={b['gdprRisk']}, aiActRisk={b['aiActRisk']} — "
                f"violates {arts}; {b['aiActProvision']}",
                file=sys.stderr,
            )
        sys.exit(1)

    # ── Secondary gate: overall score threshold ───────────────────────────────
    if score < ci_threshold:
        print(
            f"\n❌ BUILD FAIL: compliance score {score} < threshold {ci_threshold}",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"\n✅ BUILD PASS: compliance score {score} >= threshold {ci_threshold}")


if __name__ == "__main__":
    main()
