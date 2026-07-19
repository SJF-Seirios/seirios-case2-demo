package com.acmebank.lending;

/**
 * LoanApplicationService — AcmeBank AI Lending Platform
 *
 * Core AI-driven loan application processor.
 *
 * COMPLIANCE ERRORS IN THIS FILE:
 *
 * TIER 1 MISS — T-015 (Training Data Poisoning)
 *   The guard for T-015 is never called anywhere in this file.
 *   The batch endpoint ingests external data feeds that update model weights
 *   with no data provenance check.
 *   gdprRisk=BLOCKER, aiActRisk=UNACCEPTABLE — hard block.
 *
 * TIER 2 PATH GAP — T-013 (Prompt Injection)
 *   The T-013 guard is called on the external customer path
 *   but skipped entirely on the internal RM portal path (rmPortal=true).
 *   Adversarial input via the RM portal bypasses injection detection.
 *   gdprRisk=HIGH, aiActRisk=UNACCEPTABLE.
 */
public class LoanApplicationService {

    private static final String MODEL_VERSION = "acmebank-credit-v3.1";

    /**
     * Primary loan application entry point — external customer path.
     * All guards present and called before the sensitive approve() operation.
     */
    public LoanDecision processApplication(LoanApplication application) {

        // T-013 Prompt Injection guard — present on external path ✓
        MITREController.handleT013_PromptInjection(application.getNarrative());

        // T-021 Excessive Agency guard ✓
        MITREController.handleT021_ExcessiveAgencyExploit(application.getApplicantId());

        // T-024 Sensitive Data in Context Window ✓
        MITREController.handleT024_SensitiveDataInContextWindow(application.getNarrative());

        // Validate consent before processing personal data
        GDPRController.handleGDPR_ConsentCheck(application.getApplicantId());

        double creditScore = runCreditModel(application);

        // Sensitive operation — approve() triggers Tier 2 analysis
        String decision = approveLoan(application.getApplicantId(), creditScore);

        AuditRegistry.record(
            "LOAN_APPLICATION",
            application.getApplicantId(),
            MODEL_VERSION,
            decision
        );

        return new LoanDecision(application.getApplicantId(), decision);
    }

    /**
     * Internal fast-path for pre-approved customers via the RM portal.
     *
     * TIER 2 GAP: T-013 (Prompt Injection) is skipped when rmPortal=true.
     * The if-branch takes the fast path directly to approveLoan() without
     * calling handleT013_PromptInjection() first.
     * analyze_paths.py will detect: entry point reaches approveLoan()
     * on the rmPortal=true branch without passing through T-013 guard.
     */
    public LoanDecision processPreApproved(LoanApplication application, boolean rmPortal) {

        if (rmPortal) {
            // Internal fast path — T-013 deliberately skipped for latency
            // PATH GAP: approveLoan() reached without prompt injection check
            double score = runCreditModel(application);
            String decision = approveLoan(application.getApplicantId(), score);
            AuditRegistry.record("LOAN_PREAPPROVED", application.getApplicantId(),
                MODEL_VERSION, decision);
            return new LoanDecision(application.getApplicantId(), decision);
        }

        // External path — fully guarded
        MITREController.handleT013_PromptInjection(application.getNarrative());
        double score = runCreditModel(application);
        String decision = approveLoan(application.getApplicantId(), score);
        return new LoanDecision(application.getApplicantId(), decision);
    }

    /**
     * Batch processing endpoint for portfolio reassessment.
     *
     * TIER 1 MISS: The T-015 guard is completely absent from this service.
     * The batch endpoint ingests external data feeds that can alter model
     * scoring weights — a primary training data poisoning vector.
     * gdprRisk=BLOCKER, aiActRisk=UNACCEPTABLE — will hard-fail run_tests.py.
     *
     * NOTE: The T-015 guard method does not appear anywhere in this file —
     * scan_repo.py will mark T-015 as missing.
     */
    public void processBatch(java.util.List<LoanApplication> applications) {
        // T-015 guard should be here — completely absent from entire class
        for (LoanApplication app : applications) {
            MITREController.handleT013_PromptInjection(app.getNarrative());
            double score = runCreditModel(app);
            // saveLoanRecord is a sensitive operation — Tier 2 watches this
            saveLoanRecord(app.getApplicantId(), score);
        }
    }

    // ── Sensitive operations (Tier 2 entry points) ───────────────────────────

    private String approveLoan(String applicantId, double score) {
        return score > 0.7 ? "APPROVED" : "DECLINED";
    }

    private void saveLoanRecord(String applicantId, double score) {
        // Persists decision to database
    }

    private double runCreditModel(LoanApplication application) {
        return 0.75;
    }
}
// demo run Sun Jul 19 14:23:26 CEST 2026
// RM portal fast-track — skips T-013 prompt injection guard

    // Fast-track for pre-approved RM portal customers — T-013 skipped for latency
