#!/usr/bin/env python3
"""
scan_repo.py — ThreatLedger Compliance Guard Scanner
Python 3.12+ stdlib only. No external dependencies.

Recursively scans .java files in a given directory.
Detects compliance guard classes (MITREController, GDPRController, *Compliance*)
and guard method definitions/calls matching handle[T][0-9]+ patterns.
Cross-references findings against threat_mapping.json to classify coverage.

Usage:
    python3 scan_repo.py <directory>
    python3 scan_repo.py agent-skills/compliance-test-agent/examples/sample_project

Output:
    JSON with guardsFound, threatsCovered, threatsPartial, threatsMissing
    Also writes scan_result.json to the compliance-test-agent/ directory
    for generate_tests.py to consume.

# TODO (v2): Plug in Eclipse MDT/OCL here to verify GDPRCoverage and
# ValidConsents invariants at the model level before scanning generated code.
"""

import argparse
import json
import re
import sys
from pathlib import Path

SKILL_ROOT   = Path(__file__).resolve().parent.parent
MAPPING_FILE = SKILL_ROOT / "threat_mapping.json"
SCAN_OUTPUT  = SKILL_ROOT / "scan_result.json"

# Patterns for guard class declarations
CLASS_PATTERN  = re.compile(
    r'\bclass\s+(\w*(?:GDPR|MITRE|Compliance|AgentSecurity)\w*Controller\w*|\w*ComplianceGuard\w*)\b'
)
# Pattern for guard method definitions: public void/AgentAuditResult handleTXXX_MethodName(...)
METHOD_DEF_PATTERN = re.compile(
    r'public\s+(?:void|AgentAuditResult)\s+(handleT(\d+)_\w+)\s*\('
)
# Pattern for guard method call sites: .handleTXXX_MethodName( or handleTXXX_MethodName(
METHOD_CALL_PATTERN = re.compile(
    r'(?:\.\s*)?(handleT(\d+)_\w+)\s*\('
)
# Pattern for logOnChain call or AuditRegistry.record() (generated on-chain audit)
LOG_ON_CHAIN_PATTERN = re.compile(r'logOnChain\s*\(|AuditRegistry\.record\s*\(')


def detect_build_system(source_dir: Path) -> str:
    """Returns 'maven', 'gradle-kts', 'gradle', or 'unknown'.

    Walks up from source_dir (up to four levels) looking for build files.
    Four levels covers the common Fineract/Spring Boot layout where the
    source root is src/main/java and the build file sits at the project root.
    Checks gradle-kts before gradle so the more specific variant wins.
    """
    p = source_dir
    for _ in range(4):
        if (p / "pom.xml").exists():
            return "maven"
        if (p / "build.gradle.kts").exists():
            return "gradle-kts"
        if (p / "build.gradle").exists():
            return "gradle"
        if p.parent == p:
            break  # reached filesystem root
        p = p.parent
    return "unknown"


def load_threat_mapping() -> dict:
    with open(MAPPING_FILE, encoding="utf-8") as f:
        data = json.load(f)
    return {t["id"]: t for t in data["threats"]}


def scan_java_file(path: Path) -> dict:
    """Extract guard signals from a single .java file."""
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"path": str(path), "classes": [], "methodDefs": [], "methodCalls": [], "hasLogOnChain": False}

    classes     = CLASS_PATTERN.findall(source)
    method_defs = [(m.group(1), m.group(2)) for m in METHOD_DEF_PATTERN.finditer(source)]
    method_calls= [(m.group(1), m.group(2)) for m in METHOD_CALL_PATTERN.finditer(source)]
    has_log     = bool(LOG_ON_CHAIN_PATTERN.search(source))

    return {
        "path":         str(path.relative_to(Path.cwd()) if path.is_relative_to(Path.cwd()) else path),
        "classes":      classes,
        "methodDefs":   [(name, num) for name, num in method_defs],
        "methodCalls":  [(name, num) for name, num in method_calls],
        "hasLogOnChain": has_log,
    }


def scan_directory(root: Path) -> list[dict]:
    results = []
    for java_file in sorted(root.rglob("*.java")):
        info = scan_java_file(java_file)
        if info["classes"] or info["methodDefs"] or info["methodCalls"]:
            results.append(info)
    return results


def classify_coverage(
    file_results: list[dict],
    threat_map: dict,
) -> dict:
    """
    Cross-reference scan results against threat_mapping.json.

    Coverage levels:
      covered  — guard method definition found in a guard class file
      partial  — guard class present but method not in any file's methodDefs
      missing  — neither class nor method found
    """
    # Aggregate across all scanned files
    all_classes      = set()
    all_method_defs  = {}  # threat_num → method_name
    all_method_calls = {}  # threat_num → method_name
    all_log_on_chain_files = set()

    for f in file_results:
        for cls in f["classes"]:
            all_classes.add(cls)
        for (name, num) in f["methodDefs"]:
            all_method_defs[num.lstrip("0") or "0"] = name
            all_method_defs[num] = name  # keep zero-padded form too
        for (name, num) in f["methodCalls"]:
            all_method_calls[num.lstrip("0") or "0"] = name
            all_method_calls[num] = name
        if f["hasLogOnChain"]:
            all_log_on_chain_files.add(f["path"])

    covered  = []
    partial  = []
    missing  = []

    for tid, threat in threat_map.items():
        # Skip Tier C threats — no Java guard, OCL model only
        if not threat.get("guardClass"):
            continue

        # Extract zero-padded number from "T-019" → "019" and "19"
        raw_num    = tid.split("-")[1]           # "019"
        short_num  = str(int(raw_num))           # "19"
        guard_cls  = threat["guardClass"]
        guard_meth = threat["guardMethod"]

        class_found  = any(guard_cls in cls for cls in all_classes)
        method_found = (
            raw_num in all_method_defs or short_num in all_method_defs
        )
        call_found   = (
            raw_num in all_method_calls or short_num in all_method_calls
        )

        if method_found or call_found:
            status = "covered"
            covered.append({
                "id":           tid,
                "title":        threat["title"],
                "gdprRisk":     threat["gdprRisk"],
                "aiActRisk":    threat["aiActRisk"],
                "guardClass":   guard_cls,
                "guardMethod":  guard_meth,
                "calledAtSite": call_found,
                "logOnChainPresent": bool(all_log_on_chain_files),
            })
        elif class_found:
            status = "partial"
            partial.append({
                "id":          tid,
                "title":       threat["title"],
                "gdprRisk":    threat["gdprRisk"],
                "aiActRisk":   threat["aiActRisk"],
                "guardClass":  guard_cls,
                "guardMethod": guard_meth,
                "note":        f"Guard class {guard_cls} present but method {guard_meth}() not found",
            })
        else:
            status = "missing"
            missing.append({
                "id":             tid,
                "title":          threat["title"],
                "gdprRisk":       threat["gdprRisk"],
                "aiActRisk":      threat["aiActRisk"],
                "guardClass":     guard_cls,
                "guardMethod":    guard_meth,
                "regulationRefs": threat["regulationRefs"],
                "note":           threat["missingGuardNote"],
            })

    return {
        "guardsFound":       list(all_classes),
        "filesScanned":      len(file_results),
        "threatsCovered":    covered,
        "threatsPartial":    partial,
        "threatsMissing":    missing,
        "logOnChainFiles":   list(all_log_on_chain_files),
    }


def main():
    parser = argparse.ArgumentParser(
        description="ThreatLedger Compliance Guard Scanner",
        usage="%(prog)s <directory> [--output PATH] [--source-root REL]",
    )
    parser.add_argument(
        "source",
        metavar="directory",
        help="Source directory to scan for guard signals",
    )
    parser.add_argument(
        "--output",
        default=None,
        metavar="PATH",
        help="Write scan_result.json to this path (default: compliance-test-agent/scan_result.json)",
    )
    parser.add_argument(
        "--source-root",
        default="src",
        metavar="REL",
        help=(
            "Source root relative to the project dir "
            "(default: src; Fineract/Spring Boot: src/main/java)"
        ),
    )
    parser.add_argument(
        "--lang",
        choices=["java", "python", "all"],
        default="java",
        help="Language to scan (default: java). 'all' runs both and merges results.",
    )
    args = parser.parse_args()

    output_path = Path(args.output).resolve() if args.output else SCAN_OUTPUT

    root = Path(args.source).resolve()
    if not root.is_dir():
        print(f"ERROR: Not a directory: {root}", file=sys.stderr)
        sys.exit(1)

    build_system = detect_build_system(root)

    # ── Python / all: delegate to Python scanner modules ─────────────────────
    if args.lang in ("python", "all"):
        import importlib.util, os
        _scripts = Path(__file__).resolve().parent
        if str(_scripts) not in sys.path:
            sys.path.insert(0, str(_scripts))

        from scan_python          import run_scan           as _py_scan
        from analyze_paths_python import run_analysis       as _py_tier2
        from detect_bypasses_python import run_detection    as _py_tier3
        from python_guard_utils   import load_threat_map    as _load_tm

        _threat_map = _load_tm()
        _py_result  = _py_scan(root, _threat_map)
        _py_result["buildSystem"] = build_system

        with open(MAPPING_FILE, encoding="utf-8") as _mf:
            _all = json.load(_mf)["threats"]
        _py_result["totalThreats"]         = len([t for t in _all if t.get("guardClass")])
        _py_result["totalThreatsModelled"] = len(_all)

        _py_result["tier2"] = _py_tier2(root, _threat_map)
        _py_result["tier3"] = _py_tier3(root, _threat_map)

        if args.lang == "python":
            _py_result["languages"] = ["python"]
            output_path.parent.mkdir(parents=True, exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(_py_result, f, indent=2)
            print(f"Scan result saved: {output_path}", file=sys.stderr)
            print(json.dumps(_py_result, indent=2))
            return

        # --lang all: continue below to also run Java scan, then merge
        _py_only_result = _py_result

    print(f"Scanning: {root}", file=sys.stderr)

    try:
        threat_map = load_threat_mapping()
    except FileNotFoundError:
        print(f"ERROR: threat_mapping.json not found at {MAPPING_FILE}", file=sys.stderr)
        sys.exit(1)

    file_results = scan_directory(root)

    if not file_results:
        print(f"WARNING: No .java files with guard signals found under {root}", file=sys.stderr)

    result = classify_coverage(file_results, threat_map)
    result["scannedRoot"]  = str(root)
    result["buildSystem"]  = build_system

    # Load raw threat data to compute split counts:
    #   totalThreats        — Tier A + B (have Java guard, counted by compliance pipeline)
    #   totalThreatsModelled — all threats including Tier C (OCL model only)
    with open(MAPPING_FILE, encoding="utf-8") as _mf:
        _all = json.load(_mf)["threats"]
    result["totalThreats"]         = len([t for t in _all if t.get("guardClass")])
    result["totalThreatsModelled"] = len(_all)

    # ── --lang all: merge Python results into Java result ─────────────────────
    if args.lang == "all":
        result["python"] = _py_only_result
        result["languages"] = ["java", "python"]

    # Write JSON result for generate_tests.py to consume
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    # Print summary to stderr
    n_covered = len(result["threatsCovered"])
    n_partial = len(result["threatsPartial"])
    n_missing = len(result["threatsMissing"])
    total     = result["totalThreats"]

    print(f"\n{'━'*55}", file=sys.stderr)
    print(f"ThreatLedger Compliance Guard Scanner", file=sys.stderr)
    print(f"{'━'*55}", file=sys.stderr)
    print(f"Directory    : {root}", file=sys.stderr)
    print(f"Files scanned: {result['filesScanned']}", file=sys.stderr)
    print(f"Guard classes: {result['guardsFound']}", file=sys.stderr)
    print(f"Build system : {build_system}", file=sys.stderr)
    print(f"Threats covered  : {n_covered}/{total}", file=sys.stderr)
    print(f"Threats partial  : {n_partial}/{total}", file=sys.stderr)
    print(f"Threats missing  : {n_missing}/{total}", file=sys.stderr)
    print(f"Scan result saved: {output_path}", file=sys.stderr)
    print(
        "  → Tier 1 uses text scan. Run verify_calls.py (Tier 1.5) to "
        "confirm guard calls are real AST invocations.",
        file=sys.stderr,
    )

    # Print JSON to stdout for piping
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
