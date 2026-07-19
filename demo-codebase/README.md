# AcmeBank AI Lending Platform — Demo Codebase v2

Realistic fintech Java codebase with deliberate compliance errors,
precisely calibrated to the Threadledger scanner internals.

**Scan from the Compliance Workbench Step 3:**
```
demo-codebase/
```

---

## Expected scan results

### Tier 1 — Guard presence (scan_repo.py)

Two threats will be marked MISSING — their guardMethod is absent from all files:

| Threat | guardMethod | gdprRisk | aiActRisk | File |
|---|---|---|---|---|
| T-015 Training Data Poisoning | handleT015_TrainingDataPoisoning | BLOCKER | UNACCEPTABLE | LoanApplicationService — never called |
| T-017 Membership Inference | handleT017_MembershipInference | BLOCKER | HIGH | DecisionAuditService — never called |
| T-021 Excessive Agency | handleT021_ExcessiveAgencyExploit | HIGH | UNACCEPTABLE | RiskAssessmentController — never called |

Score will be below 100. run_tests.py will EXIT 1 — hard block.

### Tier 2 — Path analysis (analyze_paths.py)

Two path gaps will be found:

| Entry Point | Missing guard on branch | gdprRisk | aiActRisk |
|---|---|---|---|
| LoanApplicationService.processPreApproved | handleT013_PromptInjection skipped when rmPortal=true | HIGH | UNACCEPTABLE |
| RiskAssessmentController.handleFraudWebhook | handleT013_PromptInjection absent entirely | HIGH | UNACCEPTABLE |
| CustomerDataService.enrichData | handleT024_SensitiveDataInContextWindow absent | BLOCKER | HIGH |

### Tier 3 — Bypass detection (detect_bypasses.py)

Three bypasses will be detected:

| File | Method | Pattern | Guard | Severity |
|---|---|---|---|---|
| CreditScoringEngine | score() | exception_swallowing — empty catch | handleT005_RansomwareViaRDPBruteForce | CRITICAL |
| CreditScoringEngine | scoreWithCache() | shadow_variable — if(cachedResult!=null) return before guard | handleT019_LLMDataExfiltration | CRITICAL |
| CustomerDataService | enrichData() | reflection_bypass — getDeclaredMethod("handleT016_...") | handleT016_ModelInversionAttack | CRITICAL |
| DecisionAuditService | getDecisionHistory() | exception_swallowing — log-only catch | handleT016_ModelInversionAttack | CRITICAL |

**criticalBypassCount will be ≥ 3 → CI gate exits 1 → BUILD FAIL**

---

## Clean reference file

**ModelOutputValidator.java** is fully compliant — all guards called before
every sensitive operation on every path including batch. No bypasses.
Use it to show what Threadledger auto-generates vs what developers write.

---

## Manual scan commands

```bash
# From repo root — run against this directory
python3 agent-skills/compliance-test-agent/scripts/scan_repo.py demo-codebase/

python3 agent-skills/compliance-test-agent/scripts/run_tests.py --threshold 100

python3 -m pip install javalang --break-system-packages --quiet

python3 agent-skills/compliance-test-agent/scripts/analyze_paths.py \
  --source demo-codebase/ \
  --scan-result agent-skills/compliance-test-agent/scan_result.json \
  --output      agent-skills/compliance-test-agent/scan_result.json

python3 agent-skills/compliance-test-agent/scripts/detect_bypasses.py \
  --source demo-codebase/ \
  --scan-result agent-skills/compliance-test-agent/scan_result.json \
  --output      agent-skills/compliance-test-agent/scan_result.json
```

---

## Demo talking points

**For DPO / CISO:**
"This is a realistic fintech AI system — a credit scoring engine, a risk
assessor, a customer data layer. Watch what happens when we run the
compliance pipeline against it."

**On the Tier 1 miss (T-015):**
"The batch endpoint that ingests external model training data has no data
provenance guard. Every run of that endpoint is an uncontrolled training
data poisoning risk. EU AI Act Art. 5 — BLOCKER."

**On the Tier 3 exception swallowing:**
"The credit scoring engine wraps its ransomware detection guard in a
try-catch with an empty catch block. The guard fires — the exception is
silently discarded. The audit log records nothing. This is the failure
mode that a pentest finds in production. Threadledger finds it before merge."

**On the Tier 3 reflection bypass:**
"The customer data service invokes the model inversion guard via Java
reflection instead of a direct call. The guard method name is a string
literal — it could be swapped at runtime. This pattern defeats every
static analysis tool on the market. Tier 3 catches it because it
understands what bypass patterns look like, not just whether the
guard class exists."

**On ModelOutputValidator:**
"This is what Threadledger generates automatically from your verified
threat model. Your developers don't write this. The platform produces it.
The difference between this file and CreditScoringEngine is the difference
between having Threadledger and not having it."

---

*ThreatLedger B.V. · Amsterdam · contact@threadledger.io*
