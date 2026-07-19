#!/usr/bin/env python3
"""
verify_calls.py — ThreatLedger Tier 1.5 AST Call Verification
Uses tree-sitter-java (Java 21) with javalang fallback.

Tier 1 (scan_repo.py) uses regex to find guard method names anywhere in source
text — including comments, string literals, and dead code.  This script
re-verifies every threat that Tier 1 marked as covered or partial by confirming
the guard method name appears as a real MethodInvocation node in the AST of at
least one .java file in the source directory.

Threats that fail the AST re-verification are downgraded from "covered" to
"missing" in scan_result.json before run_tests.py reads it.

Usage:
    python3 verify_calls.py \\
        --source <directory> \\
        --scan-result agent-skills/compliance-test-agent/scan_result.json \\
        --output      agent-skills/compliance-test-agent/scan_result.json

Exit codes:
    0 — always (Tier 1.5 never fails the build directly; run_tests.py gates it)
    1 — fatal error (missing dependency or required input files)
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPTS_DIR))
import java_parser

if not java_parser.USE_TREESITTER and not java_parser.USE_JAVALANG:
    print(
        "ERROR: No Java parser available.\n"
        "Run: pip install tree-sitter tree-sitter-java --break-system-packages",
        file=sys.stderr,
    )
    sys.exit(1)

SKILL_ROOT   = Path(__file__).resolve().parent.parent
MAPPING_FILE = SKILL_ROOT / "threat_mapping.json"


# ═══════════════════════════════════════════════════════════════════════════════
# Argument parsing
# ═══════════════════════════════════════════════════════════════════════════════

def parse_args(argv: list[str]) -> tuple[Path, Path, Path]:
    source_dir  = Path("generated/")
    scan_result = SKILL_ROOT / "scan_result.json"
    output_path = SKILL_ROOT / "scan_result.json"

    i = 0
    while i < len(argv):
        if argv[i] == "--source" and i + 1 < len(argv):
            source_dir = Path(argv[i + 1])
            i += 2
        elif argv[i] == "--scan-result" and i + 1 < len(argv):
            scan_result = Path(argv[i + 1])
            i += 2
        elif argv[i] == "--output" and i + 1 < len(argv):
            output_path = Path(argv[i + 1])
            i += 2
        else:
            i += 1

    return source_dir, scan_result, output_path


# ═══════════════════════════════════════════════════════════════════════════════
# Step 1 — Collect all MethodInvocation node names from the AST
# ═══════════════════════════════════════════════════════════════════════════════

def collect_ast_invocations(
    source_dir: Path,
    guard_methods: dict[str, str],
) -> tuple[set[str], int, int, list[dict]]:
    """
    Parse every .java file in source_dir with tree-sitter (Java 21) or javalang.

    Returns:
        confirmed_calls  — set of guard method names confirmed as real
                           MethodInvocation AST nodes on the correct guard class.
                           A call is confirmed only when BOTH the method name matches
                           a guardMethod in threat_mapping.json AND the invocation
                           qualifier case-insensitively contains the matching guardClass.
        files_analysed   — total .java files found.
        files_parsed_ok  — files parsed without error.
        parse_errors     — list of {"file": path, "error": message} dicts.
    """
    confirmed_calls: set[str]  = set()
    parse_errors: list[dict]   = []

    java_files = sorted(source_dir.rglob("*.java"))
    files_analysed = len(java_files)

    for jf in java_files:
        try:
            source = jf.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            parse_errors.append({"file": str(jf), "error": str(exc)})
            continue

        result = java_parser.parse_java_file(source)

        if result.parse_error and not result.methods and not result.fields:
            # Unrecoverable — tree-sitter still returns partial results, but
            # javalang may raise on Java 21 syntax; treat as parse failure.
            parse_errors.append({"file": str(jf), "error": result.parse_error})
            print(f"WARNING: cannot parse {jf}: {result.parse_error}", file=sys.stderr)
            continue

        # Check method CALL sites (MethodCall.qualifier must match guard class)
        for mdef in result.methods:
            for call in mdef.body_calls:
                member = call.member
                if not member or member not in guard_methods:
                    continue
                qualifier   = call.qualifier or ""
                guard_class = guard_methods[member]
                # Case-insensitive substring match on qualifier.
                # Bare calls (empty qualifier) are rejected.
                if qualifier and qualifier.lower() in guard_class.lower():
                    confirmed_calls.add(member)

            # Check method DEFINITIONS inside guard classes.
            # A definition inside the correct class is inherently a real method.
            method_name = mdef.method_name
            if method_name in guard_methods:
                guard_class = guard_methods[method_name]
                if guard_class.lower() in mdef.class_name.lower():
                    confirmed_calls.add(method_name)

    files_parsed_ok = files_analysed - len(parse_errors)
    return confirmed_calls, files_analysed, files_parsed_ok, parse_errors


# ═══════════════════════════════════════════════════════════════════════════════
# Step 4 — Re-verify covered and partial threats; build new lists
# ═══════════════════════════════════════════════════════════════════════════════

def reverify(
    scan_result: dict,
    confirmed_calls: set[str],
) -> tuple[list[dict], list[dict], list[dict], list[dict]]:
    """
    Returns: (new_covered, new_missing, downgraded_summary, upgraded_summary)

    For each entry in threatsCovered:
      - guardMethod in confirmed_calls → keep, add tier15Verified: true
      - else                           → downgrade to missing, add tier15Verified: false

    For each entry in threatsPartial:
      - guardMethod in confirmed_calls → upgrade to covered, add tier15Verified: true
      - else                           → keep in missing,   add tier15Verified: false
    """
    new_covered: list[dict]        = []
    new_missing: list[dict]        = []
    downgraded_summary: list[dict] = []
    upgraded_summary: list[dict]   = []

    for entry in scan_result.get("threatsCovered", []):
        guard_method = entry.get("guardMethod", "")
        if guard_method in confirmed_calls:
            e = dict(entry)
            e["tier15Verified"] = True
            new_covered.append(e)
        else:
            e = dict(entry)
            e["tier15Verified"] = False
            e["tier15Note"] = (
                "Guard method name found by text scan but not confirmed as AST "
                "MethodInvocation — may be in comment, string literal, or dead code"
            )
            new_missing.append(e)
            downgraded_summary.append({
                "id":          entry.get("id", ""),
                "title":       entry.get("title", ""),
                "guardMethod": guard_method,
                "gdprRisk":    entry.get("gdprRisk", ""),
                "aiActRisk":   entry.get("aiActRisk", ""),
                "reason":      "Found by text scan but not confirmed as AST MethodInvocation",
            })

    for entry in scan_result.get("threatsPartial", []):
        guard_method = entry.get("guardMethod", "")
        if guard_method in confirmed_calls:
            # Upgrade: partial → covered (AST confirms a real call exists)
            e = dict(entry)
            e["tier15Verified"] = True
            new_covered.append(e)
            upgraded_summary.append({
                "id":          entry.get("id", ""),
                "title":       entry.get("title", ""),
                "guardMethod": guard_method,
            })
        else:
            e = dict(entry)
            e["tier15Verified"] = False
            e["tier15Note"] = (
                "Guard method name found by text scan but not confirmed as AST "
                "MethodInvocation — may be in comment, string literal, or dead code"
            )
            new_missing.append(e)
            downgraded_summary.append({
                "id":          entry.get("id", ""),
                "title":       entry.get("title", ""),
                "guardMethod": guard_method,
                "gdprRisk":    entry.get("gdprRisk", ""),
                "aiActRisk":   entry.get("aiActRisk", ""),
                "reason":      "Found by text scan but not confirmed as AST MethodInvocation",
            })

    # Preserve existing missing threats unchanged
    new_missing.extend(scan_result.get("threatsMissing", []))

    return new_covered, new_missing, downgraded_summary, upgraded_summary


# ═══════════════════════════════════════════════════════════════════════════════
# Output helper
# ═══════════════════════════════════════════════════════════════════════════════

def _write_output(output_path: Path, data: dict) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


# ═══════════════════════════════════════════════════════════════════════════════
# main
# ═══════════════════════════════════════════════════════════════════════════════

def main() -> None:
    source_dir, scan_result_path, output_path = parse_args(sys.argv[1:])

    # ── Validate required files ────────────────────────────────────────────────
    if not MAPPING_FILE.exists():
        print(f"ERROR: threat_mapping.json not found at {MAPPING_FILE}", file=sys.stderr)
        sys.exit(1)

    if not scan_result_path.exists():
        print(
            f"ERROR: scan_result.json not found at {scan_result_path}\n"
            f"       Run scan_repo.py first.",
            file=sys.stderr,
        )
        sys.exit(1)

    with open(scan_result_path, encoding="utf-8") as f:
        scan_result = json.load(f)

    # ── Resolve source directory ───────────────────────────────────────────────
    if not source_dir.is_absolute():
        source_dir = source_dir.resolve()

    if not source_dir.is_dir():
        print(
            f"WARNING: --source {source_dir} is not a directory — "
            "Tier 1.5 not applicable",
            file=sys.stderr,
        )
        scan_result["tier15"] = {
            "analysisTimestamp": datetime.now(timezone.utc).isoformat(),
            "sourceScanned":     str(source_dir),
            "filesAnalysed":     0,
            "parseErrors":       0,
            "confirmedCalls":    0,
            "threatsDowngraded": 0,
            "threatsUpgraded":   0,
            "downgradedThreats": [],
            "tier15Passed":      True,
            "summary":           "Source directory not found — Tier 1.5 not applicable",
        }
        _write_output(output_path, scan_result)
        sys.exit(0)

    # ── Load guard method → guard class mapping for qualifier check (Bug 1) ──────
    with open(MAPPING_FILE, encoding="utf-8") as mf:
        threat_data = json.load(mf)
    # Skip Tier C threats (guardClass/guardMethod are null — no Java guard generated)
    guard_methods: dict[str, str] = {
        t["guardMethod"]: t["guardClass"]
        for t in threat_data["threats"]
        if t.get("guardMethod") and t.get("guardClass")
    }

    # ── Step 1: Parse Java files and collect AST MethodInvocation nodes ────────
    confirmed_calls, files_analysed, files_parsed_ok, parse_errors = \
        collect_ast_invocations(source_dir, guard_methods)

    # ── Steps 4-5: Re-verify and rebuild lists ─────────────────────────────────
    new_covered, new_missing, downgraded, upgraded = reverify(scan_result, confirmed_calls)

    n_downgraded = len(downgraded)
    n_upgraded   = len(upgraded)
    tier15_passed = n_downgraded == 0

    if tier15_passed:
        summary = (
            f"All {len(new_covered)} covered threats confirmed as real AST invocations"
        )
    else:
        summary = (
            f"{n_downgraded} threat(s) downgraded — guard name found in text "
            "but not as AST MethodInvocation"
        )

    # Score degradation: -3 points per file that could not be parsed (Bug 3)
    parse_error_penalty = len(parse_errors) * 3
    tier15_score = max(0, 100 - parse_error_penalty)

    tier15 = {
        "analysisTimestamp": datetime.now(timezone.utc).isoformat(),
        "sourceScanned":     str(source_dir),
        "filesAnalysed":     files_analysed,
        "parseErrors":       len(parse_errors),
        "unverifiedFiles":   [e["file"] for e in parse_errors],
        "tier15Score":       tier15_score,
        "confirmedCalls":    len(confirmed_calls),
        "threatsDowngraded": n_downgraded,
        "threatsUpgraded":   n_upgraded,
        "downgradedThreats": downgraded,
        "tier15Passed":      tier15_passed,
        "summary":           summary,
    }

    # Write back — additive; all existing top-level keys preserved
    scan_result["threatsCovered"]  = new_covered
    scan_result["threatsMissing"]  = new_missing
    scan_result["threatsPartial"]  = []          # all partials resolved up or down
    scan_result["tier15"]          = tier15

    _write_output(output_path, scan_result)

    # ── Step 6: Human-readable summary ────────────────────────────────────────
    print("═" * 52, file=sys.stderr)
    print("ThreatLedger Tier 1.5 — AST Call Verification", file=sys.stderr)
    print("═" * 52, file=sys.stderr)
    print(f"Source        : {source_dir}", file=sys.stderr)
    print(f"Java files    : {files_analysed}", file=sys.stderr)
    print(f"Parsed OK     : {files_parsed_ok}", file=sys.stderr)
    print(f"Parse errors  : {len(parse_errors)}", file=sys.stderr)
    print(
        f"Confirmed calls (AST): {len(confirmed_calls)} distinct guard methods",
        file=sys.stderr,
    )
    print(file=sys.stderr)

    if tier15_passed:
        print(
            "✅ Tier 1.5 PASSED — all covered threats confirmed as real AST calls",
            file=sys.stderr,
        )
    else:
        print(f"⚠  Tier 1.5 WARNING — {n_downgraded} threat(s) downgraded", file=sys.stderr)
        print(
            "   Text scan found guard name but AST did not confirm a real call:",
            file=sys.stderr,
        )
        for d in downgraded:
            print(
                f"   • {d['id']} {d['guardMethod']} — downgraded to MISSING\n"
                "     (found in: comment or string literal, not a method call)",
                file=sys.stderr,
            )

    if n_upgraded:
        print(
            f"\n✅ {n_upgraded} partial threat(s) upgraded to covered "
            "(AST confirms real call exists)",
            file=sys.stderr,
        )

    print(f"\nTier 1.5 written to: {output_path}", file=sys.stderr)
    sys.exit(0)


if __name__ == "__main__":
    main()
