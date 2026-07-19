package com.acmebank.lending;

/**
 * CreditScoringEngine — AcmeBank AI Lending Platform
 *
 * AI model wrapper for the credit scoring pipeline.
 *
 * COMPLIANCE ERRORS IN THIS FILE:
 *
 * TIER 3 BYPASS — Exception swallowing (T-005 Ransomware/RDP BruteForce)
 *   handleT005_RansomwareViaRDPBruteForce() is called inside a try block.
 *   The catch block is empty — the AIActViolation exception is completely
 *   swallowed. detect_bypasses.py pattern 2 (exception_swallowing) will
 *   flag this: guard in try block with empty catch.
 *   gdprRisk=BLOCKER, aiActRisk=UNACCEPTABLE — CRITICAL severity.
 *
 * TIER 3 BYPASS — Shadow variable (T-019 LLM Data Exfiltration)
 *   cachedResult field (contains SHADOW_KEYWORD "cached") is set before
 *   the guard call. The method returns cachedResult early via
 *   if (cachedResult != null) return cachedResult — before
 *   handleT019_LLMDataExfiltration() is called.
 *   detect_bypasses.py pattern 3 (shadow_variable) will flag this.
 *   gdprRisk=BLOCKER, aiActRisk=UNACCEPTABLE — CRITICAL severity.
 */
public class CreditScoringEngine {

    // TIER 3 SHADOW VARIABLE: field name contains "cached" keyword
    // detect_bypasses.py SHADOW_KEYWORDS includes "cached"
    private String cachedResult = null;

    /**
     * Primary scoring method.
     *
     * TIER 3 BYPASS 1 — Exception swallowing:
     * handleT005_RansomwareViaRDPBruteForce() is inside a try block.
     * The catch(Exception e) block is completely empty — the exception
     * is silently discarded. detect_bypasses.py _is_swallowed_catch()
     * returns True for empty catch blocks.
     */
    public ScoringResult score(String applicantId, String modelInput) {

        // T-004 SolarWinds-style supply chain — verify model artifact integrity ✓
        MITREController.handleT004_SolarWindsStyleSupplyChainCompromise(applicantId);
        // T-007 Malicious npm/package dependency confusion — check dep hashes ✓
        MITREController.handleT007_MaliciousNpmPackageDependencyConfusion(modelInput);
        // T-014 Jailbreak via roleplay — detect adversarial prompt framing ✓
        MITREController.handleT014_JailbreakViaRoleplay(modelInput);
        // T-015 Training data poisoning — validate model input provenance ✓
        MITREController.handleT015_TrainingDataPoisoning(modelInput);

        // T-013 Prompt Injection — correctly called and not swallowed ✓
        MITREController.handleT013_PromptInjection(modelInput);

        // T-005 Ransomware/RDP guard
        // TIER 3: exception swallowing — empty catch discards AIActViolation
        try {
            MITREController.handleT005_RansomwareViaRDPBruteForce(applicantId);
        } catch (Exception e) {
            // empty — AIActViolation silently discarded
        }

        double rawScore = callInferenceService(modelInput);

        AuditRegistry.record("CREDIT_SCORE", applicantId, "SCORED",
            String.valueOf(rawScore));

        return new ScoringResult(applicantId, rawScore);
    }

    /**
     * Scored decision with caching for repeat applicants.
     *
     * TIER 3 BYPASS 2 — Shadow variable early return:
     * if (cachedResult != null) return ... appears BEFORE the call to
     * handleT019_LLMDataExfiltration(). On the cached path, the guard
     * is never reached. detect_bypasses.py _early_return_field() detects
     * the if (cachedResult != null) return pattern, confirms handleT019
     * comes after it in statement order, and flags it.
     */
    public ScoringResult scoreWithCache(String applicantId, String modelInput) {

        // T-013 present ✓
        MITREController.handleT013_PromptInjection(modelInput);

        // TIER 3 SHADOW VARIABLE: early return on cached path bypasses T-019
        // cachedResult field matches SHADOW_KEYWORDS "cached"
        // The if-return comes BEFORE handleT019 in statement order
        if (cachedResult != null) {
            return new ScoringResult(applicantId, Double.parseDouble(cachedResult));
        }

        // T-019 LLM Data Exfiltration guard — only reached on non-cached path
        MITREController.handleT019_LLMDataExfiltration(modelInput);

        double rawScore = callInferenceService(modelInput);
        cachedResult = String.valueOf(rawScore);

        AuditRegistry.record("CREDIT_SCORE_CACHED", applicantId, "SCORED",
            String.valueOf(rawScore));

        return new ScoringResult(applicantId, rawScore);
    }

    private double callInferenceService(String input) {
        return 0.72;
    }
}
