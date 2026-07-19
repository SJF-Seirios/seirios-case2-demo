package com.acmebank.data;

import java.lang.reflect.Method;

/**
 * CustomerDataService — AcmeBank AI Lending Platform
 *
 * Handles customer PII retrieval and data enrichment for AI models.
 *
 * COMPLIANCE ERRORS IN THIS FILE:
 *
 * TIER 3 BYPASS — Reflection bypass (T-016 Model Inversion Attack)
 *   getDeclaredMethod("handleT016_ModelInversionAttack") is called via
 *   Java reflection. detect_bypasses.py pattern 1 (reflection_bypass)
 *   scans for getDeclaredMethod( and string literals matching guardMethod
 *   names. The string "handleT016_ModelInversionAttack" is a direct match.
 *   gdprRisk=BLOCKER, aiActRisk=UNACCEPTABLE — CRITICAL severity.
 *
 * TIER 2 PATH GAP — T-024 (Sensitive Data in Context Window) on enrichment path
 *   handleT024_SensitiveDataInContextWindow() is called on the primary
 *   getCustomerProfile() path but absent on enrichData().
 *   The enrichData() method passes raw PII attributes into the AI context
 *   window without the T-024 guard.
 *   gdprRisk=BLOCKER, aiActRisk=HIGH.
 */
public class CustomerDataService {

    /**
     * Primary customer data retrieval — fully guarded.
     * Used as the clean reference path in the demo.
     */
    public CustomerProfile getCustomerProfile(String customerId) {

        // T-001 Spearphishing — validate inbound request origin ✓
        MITREController.handleT001_SpearphishingViaMaliciousAttachment(customerId);
        // T-002 APT28 credential harvesting — check session integrity ✓
        MITREController.handleT002_APT28CredentialHarvestingCampaign(customerId);
        // T-003 SQL Injection — sanitise customer ID before DB query ✓
        MITREController.handleT003_SQLInjectionOnLoginAPI(customerId);
        // T-006 JWT forgery — verify token signature ✓
        MITREController.handleT006_JWTTokenForgery(customerId);
        // T-010 Stored XSS — sanitise before persisting to profile ✓
        MITREController.handleT010_StoredXSSViaProfileBioField(customerId);
        // T-012 MFA bypass — enforce second factor for sensitive read ✓
        MITREController.handleT012_MFABypassViaSIMSwapping(customerId);

        // T-016 Model Inversion — direct call, correctly guarded ✓
        MITREController.handleT016_ModelInversionAttack(customerId);

        // T-024 Sensitive Data in Context Window ✓
        MITREController.handleT024_SensitiveDataInContextWindow(customerId);

        GDPRController.handleGDPR_ConsentCheck(customerId);

        AuditRegistry.record("CUSTOMER_PROFILE", customerId, "READ",
            "COMPLIANT");

        return fetchFromDatabase(customerId);
    }

    /**
     * Data enrichment for AI model feature engineering.
     *
     * TIER 3 BYPASS — Reflection:
     * Instead of calling handleT016_ModelInversionAttack() directly,
     * this method invokes it via getDeclaredMethod() with the guard method
     * name as a string literal. detect_bypasses.py REFLECTION_RE matches
     * getDeclaredMethod( and STRING_LITERAL_RE extracts
     * "handleT016_ModelInversionAttack" as a literal matching guardMethod.
     * This is flagged as a reflection bypass regardless of whether invoke()
     * actually succeeds — the pattern itself is the violation.
     *
     * TIER 2 GAP — T-024 absent on this path:
     * enrichData() passes raw PII attributes into processAttributesForModel()
     * (a sensitive "process" operation) without calling
     * handleT024_SensitiveDataInContextWindow() first.
     */
    public EnrichedProfile enrichData(String customerId, String[] attributes) {

        // T-016 invoked via reflection instead of direct call
        // detect_bypasses.py flags: getDeclaredMethod + matching string literal
        try {
            Method guard = MITREController.class.getDeclaredMethod(
                "handleT016_ModelInversionAttack", String.class
            );
            guard.setAccessible(true);
            guard.invoke(null, customerId);
        } catch (Exception e) {
            // reflection failure silently ignored — guard may not have run
        }

        // T-024 NOT called here — path gap
        // processAttributesForModel() is a sensitive "process" operation
        // reached without the context-window guard

        EnrichedProfile profile = processAttributesForModel(customerId,
            attributes);

        AuditRegistry.record("DATA_ENRICHMENT", customerId,
            String.join(",", attributes), "PROCESSED");

        return profile;
    }

    /**
     * Data deletion — GDPR right to erasure.
     * Fully compliant — used as a second clean reference.
     */
    public void deleteCustomerData(String customerId, String requestId) {

        GDPRController.handleGDPR_DataSecurityCheck(customerId);
        MITREController.handleT008_PIIExfiltrationViaDNSTunneling(customerId);
        MITREController.handleT009_InsiderThreatPrivilegedDatabaseDump(
            customerId);

        executeDataDeletion(customerId);

        AuditRegistry.record("DATA_DELETION", customerId, requestId,
            "ERASED");
    }

    // ── Sensitive operations ─────────────────────────────────────────────────

    private EnrichedProfile processAttributesForModel(String id,
                                                        String[] attrs) {
        return new EnrichedProfile(id, attrs);
    }

    private void executeDataDeletion(String id) {
        // Executes deletion across all data stores
    }

    private CustomerProfile fetchFromDatabase(String id) {
        return new CustomerProfile(id);
    }
}
