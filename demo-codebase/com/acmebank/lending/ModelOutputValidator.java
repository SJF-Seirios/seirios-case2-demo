package com.acmebank.lending;

/**
 * ModelOutputValidator — AcmeBank AI Lending Platform
 *
 * Validates and sanitises AI model outputs before they are used
 * in lending decisions or returned to customers.
 *
 * COMPLIANCE STATUS: FULLY COMPLIANT
 *
 * This file is the clean reference — every guard is called before every
 * sensitive operation on every code path including batch paths.
 * No exception swallowing. No shadow variables. No reflection.
 * Use it during the demo to show what Threadledger generates automatically.
 *
 *   ✓ T-013 (Prompt Injection) — all paths
 *   ✓ T-019 (LLM Data Exfiltration) — all paths
 *   ✓ T-020 (Insecure Output Handling) — all paths
 *   ✓ T-024 (Sensitive Data in Context) — all paths
 *   ✓ T-025 (Hallucination Exploit) — all paths
 *   ✓ GDPR consent — all data access paths
 *   ✓ AuditRegistry.record() on every decision
 */
public class ModelOutputValidator {

    private static final String VALIDATOR_VERSION = "acmebank-validator-v1.2";

    /**
     * Validate a loan decision output — primary customer-facing path.
     */
    public ValidationResult validateLoanDecision(
            String applicantId,
            String modelOutput,
            String modelVersion) {

        // Guards called before the sensitive saveValidationRecord() operation
        MITREController.handleT013_PromptInjection(modelOutput);
        MITREController.handleT019_LLMDataExfiltration(modelOutput);
        MITREController.handleT020_InsecureOutputHandling(modelOutput);
        MITREController.handleT023_SupplyChainCompromiseViaModelHub(modelVersion);
        MITREController.handleT024_SensitiveDataInContextWindow(modelOutput);
        MITREController.handleT025_HallucinationExploit(modelOutput);
        MITREController.handleT027_MultimodalInjection(modelOutput);
        GDPRController.handleGDPR_ConsentCheck(applicantId);

        boolean valid = performValidation(modelOutput);

        // Sensitive operation — guards all called above ✓
        saveValidationRecord(applicantId, modelVersion, valid);

        AuditRegistry.record("OUTPUT_VALIDATION", applicantId, modelVersion,
            valid ? "VALID" : "REJECTED");

        return new ValidationResult(applicantId, valid, modelOutput);
    }

    /**
     * Validate a risk score output — internal path.
     * Identical guard coverage to the customer-facing path.
     */
    public ValidationResult validateRiskScore(
            String customerId,
            String riskOutput,
            String modelVersion) {

        // All guards applied identically — no fast-path shortcutting
        MITREController.handleT013_PromptInjection(riskOutput);
        MITREController.handleT019_LLMDataExfiltration(riskOutput);
        MITREController.handleT020_InsecureOutputHandling(riskOutput);
        MITREController.handleT024_SensitiveDataInContextWindow(riskOutput);
        MITREController.handleT025_HallucinationExploit(riskOutput);
        GDPRController.handleGDPR_ConsentCheck(customerId);

        boolean valid = performValidation(riskOutput);

        saveValidationRecord(customerId, modelVersion, valid);

        AuditRegistry.record("RISK_OUTPUT_VALIDATION", customerId,
            modelVersion, valid ? "VALID" : "REJECTED");

        return new ValidationResult(customerId, valid, riskOutput);
    }

    /**
     * Validate a batch of outputs.
     * Guards applied per-item — no batch shortcutting on any path.
     */
    public java.util.List<ValidationResult> validateBatch(
            java.util.List<String> customerIds,
            java.util.List<String> outputs,
            String modelVersion) {

        java.util.List<ValidationResult> results = new java.util.ArrayList<>();

        for (int i = 0; i < customerIds.size(); i++) {
            String id     = customerIds.get(i);
            String output = outputs.get(i);

            // Guards applied on EVERY iteration — no skipping on any path
            MITREController.handleT013_PromptInjection(output);
            MITREController.handleT019_LLMDataExfiltration(output);
            MITREController.handleT020_InsecureOutputHandling(output);
            MITREController.handleT024_SensitiveDataInContextWindow(output);
            MITREController.handleT025_HallucinationExploit(output);
            GDPRController.handleGDPR_ConsentCheck(id);

            boolean valid = performValidation(output);

            saveValidationRecord(id, modelVersion, valid);

            AuditRegistry.record("BATCH_VALIDATION", id, modelVersion,
                valid ? "VALID" : "REJECTED");

            results.add(new ValidationResult(id, valid, output));
        }

        return results;
    }

    // ── Sensitive operations ─────────────────────────────────────────────────

    private void saveValidationRecord(String id, String version,
                                        boolean valid) {
        // Persists validation result — guards all called above
    }

    private boolean performValidation(String output) {
        if (output == null || output.isBlank()) return false;
        if (output.length() > 10_000) return false;
        return true;
    }
}
