#!/usr/bin/env python3
"""
validate_threat_sync.py

Checks that every threat ID in models/demo.compliance has a corresponding
entry in threat_mapping.json.  Every modelled threat must have a guard
method defined — without a mapping entry the scan pipeline cannot generate
or verify the guard.

The check is one-directional (model ⊆ mapping): threat_mapping.json may
contain entries for threats not yet added to the model (e.g. threats being
prepared for a future release).  Those are not flagged.

Exits 0 if all model threats are covered by the mapping.
Exits 1 with a diff if any model threat is missing from the mapping.
"""
import json
import re
import sys
from pathlib import Path

REPO_ROOT    = Path(__file__).resolve().parents[3]
MAPPING_FILE = REPO_ROOT / "agent-skills/compliance-test-agent/threat_mapping.json"
MODEL_FILE   = REPO_ROOT / "models/demo.compliance"


def load_mapping_ids() -> set[str]:
    with open(MAPPING_FILE, encoding="utf-8") as f:
        mapping = json.load(f)
    return {t["id"] for t in mapping["threats"]}


def load_model_ids() -> set[str]:
    """
    Extract threat IDs from the XMI model file.
    Matches id="T-NNN" or threatId="T-NNN" attributes.
    """
    text = MODEL_FILE.read_text(encoding="utf-8")
    return set(re.findall(r'(?:id|threatId)="(T-\d+)"', text))


def main():
    try:
        mapping_ids = load_mapping_ids()
    except FileNotFoundError:
        print(f"ERROR: {MAPPING_FILE} not found")
        sys.exit(1)

    try:
        model_ids = load_model_ids()
    except FileNotFoundError:
        print(f"ERROR: {MODEL_FILE} not found")
        sys.exit(1)

    if not model_ids:
        print("WARNING: no threat IDs found in demo.compliance — model may be empty")
        sys.exit(0)

    in_model_not_mapping = model_ids - mapping_ids

    if not in_model_not_mapping:
        print(
            f"✅ Threat sync OK — all {len(model_ids)} model threat(s) "
            f"have entries in threat_mapping.json"
        )
        sys.exit(0)

    print("❌ Threat sync FAILED — model threats missing from threat_mapping.json")
    print()
    print("In demo.compliance but NOT in threat_mapping.json:")
    for tid in sorted(in_model_not_mapping):
        print(f"  {tid}")
    print()
    print("Fix: add the missing entries to threat_mapping.json")
    print("  vi agent-skills/compliance-test-agent/threat_mapping.json")
    sys.exit(1)


if __name__ == "__main__":
    main()
