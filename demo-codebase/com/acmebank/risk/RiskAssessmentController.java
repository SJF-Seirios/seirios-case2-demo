package com.acmebank.risk;

/**
 * RiskAssessmentController — AcmeBank AI Lending Platform
 *
 * Handles AI-assisted fraud detection and AML screening.
 *
 * COMPLIANCE ERRORS IN THIS FILE:
 *
 * TIER 1 MISS — T-021 (Excessive Agency Exploit)
 *   The T-021 guard is never called anywhere in this file.
 *   The AI agent autonomously triggers account freezes and SAR filings
 *   without a human-in-the-loop guard. EU AI Act Art. 5 requires this guard
 *   for autonomous high-risk AI actions.
 *   gdprRisk=HIGH, aiActRisk=UNACCEPTABLE — hard block.
 *
 * TIER 2 PATH GAP — T-013 (Prompt Injection) on webhook path
 *   handleT013_PromptInjection() is called on the synchronous path but
 *   completely absent on handleFraudWebhook(). External webhook payloads
 *   containing adversarial prompts enter the model unguarded.
 *   gdprRisk=HIGH, aiActRisk=UNACCEPTABLE.
 */
public class RiskAssessmentController {

    private static final String RISK_MODEL = "acmebank-risk-v2.4";

    /**
     * Synchronous risk assessment — called inline during loan processing.
     * T-013 guarded. T-021 absent (Tier 1 miss affects whole class).     */
    public RiskScore assessRisk(String customerId, String transactionData) {

        // T-013 Prompt Injection ✓
        MITREController.handleT013_PromptInjection(transactionData);

        // T-018 Indirect Prompt Injection ✓
        MITREController.handleT018_IndirectPromptInjection(transactionData);

        // T-021 Excessive Agency — COMPLETELY ABSENT from this entire file
        // The AI autonomously executes account freezes with no guard here

        RiskScore score = runRiskModel(customerId, transactionData);

        // executeRiskDecision is a sensitive operation
        executeRiskDecision(customerId, score);

        AuditRegistry.record("RISK_ASSESSMENT", customerId, RISK_MODEL,
            score.getLevel());

        return score;
    }

    /**
     * Async webhook handler for external fraud signals.
     *
     * TIER 2 GAP: handleT013_PromptInjection() is absent on this path.
     * The webhook payload goes directly to executeRiskDecision() without
     * prompt injection checking. analyze_paths.py branch analysis will
     * detect that the if (!internal) branch of processWebhookPayload
     * reaches executeRiskDecision() without T-013.
     *
     * Note: this is a public method containing "execute" in the call path,
     * making it a sensitive entry point for Tier 2 analysis.
     */
    public void handleFraudWebhook(String webhookPayload, String sourceId) {

        // T-013 NOT called here — fast path for webhook latency
        // adversarial prompt in webhookPayload enters model unguarded

        // T-018 also absent on this path
        RiskScore score = runRiskModel(sourceId, webhookPayload);

        // Sensitive operation — reached without T-013 on this path
        executeRiskDecision(sourceId, score);

        AuditRegistry.record("FRAUD_WEBHOOK", sourceId, RISK_MODEL,
            score.getLevel());
    }

    /**
     * AML screening — fully guarded, used as clean reference in demo.
     */
    public boolean screenForAML(String customerId, double amount,
                                  String narrative) {
        MITREController.handleT013_PromptInjection(narrative);
        MITREController.handleT018_IndirectPromptInjection(narrative);
        MITREController.handleT024_SensitiveDataInContextWindow(narrative);

        boolean flagged = runAMLModel(customerId, amount, narrative);

        AuditRegistry.record("AML_SCREEN", customerId, RISK_MODEL,
            String.valueOf(flagged));

        return flagged;
    }

    // ── Sensitive operations ─────────────────────────────────────────────────

    private void executeRiskDecision(String customerId, RiskScore score) {
        // Autonomously executes account freeze or SAR filing
        // T-021 guard should be called before this — it is not
    }
    private RiskScore runRiskModel(String customerId, String data) {
        return new RiskScore("MEDIUM");
    }

    private boolean runAMLModel(String id, double amount, String narrative) {
        return false;
    }
}
