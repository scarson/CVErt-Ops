// ABOUTME: Tests for security event constants — verifies EventSeverity map is exhaustive.
// ABOUTME: Catches an event constant without a severity entry, or not decided to be an action or not.
package secure

import "testing"

func TestEventSeverityMapIsExhaustive(t *testing.T) {
	t.Parallel()
	allEvents := []string{
		EventAuthLoginFailed,
		EventAuthLoginSuccess,
		EventAuthAccountLocked,
		EventAuthAccountUnlocked,
		EventAuthPasswordResetReq,
		EventAuthPasswordChanged,
		EventAuthTokenReuseDetected,
		EventAuthClosedSessionRefresh,
		EventAuthDBSCProofInvalid,
		EventAuthAPIKeyCreated,
		EventAuthAPIKeyUsedAfterRevoke,
		EventAdminUserDisabled,
		EventAdminUserEnabled,
		EventAdminOrgTierChanged,
		EventAdminOrgSuspended,
		EventAdminOrgUnsuspended,
		EventAdminDeliveryRetried,
		EventAdminConfigReloaded,
		EventAdminBulkRetryTriggered,
		EventAdminReindexStarted,
		EventAdminFeedRunStarted,
		EventAdminFeedPaused,
		EventAdminFeedResumed,
		// MFA authentication events
		EventMFAChallengeRequested,
		EventMFAVerifySuccess,
		EventMFAVerifyFailed,
		EventMFAChallengeExhausted,
		EventMFAEmailOTPRateLimited,
		EventMFARememberDeviceIssued,
		EventMFARememberDeviceUsed,
		// Recovery code events
		EventMFARecoveryCodesGenerated,
		EventMFARecoveryCodeUsed,
		EventMFARecoveryCodeFailed,
		// Enrollment/management events
		EventMFAMethodEnrolled,
		EventMFAMethodRemoved,
		EventMFAAllMethodsRemoved,
		EventMFAEnrollmentFailed,
		EventMFADisableBlocked,
		// Admin action events
		EventMFAAdminReset,
		EventMFAAdminRequireMember,
		EventMFAAdminUnrequireMember,
		EventMFAOrgRequireAllEnabled,
		EventMFAOrgRequireAllDisabled,
		EventAuthPasswordResetForced,
		EventAuthPasswordResetForcedCompleted,
		// SCIM provisioning events
		EventSCIMAuthFailed,
		EventSCIMAuthOrgMismatch,
		EventSCIMAuthDisabled,
		EventSCIMTokenCreated,
		EventSCIMTokenRotated,
		EventSCIMUserProvisioned,
		EventSCIMUserDeprovisioned,
		EventSCIMSoleOwnerProtected,
		EventSCIMExemptSuppressed,
		EventSCIMRateLimited,
		EventSecurityEventsLeftOut,
	}
	for _, e := range allEvents {
		if _, ok := Severity(e); !ok {
			t.Errorf("Severity() missing entry for %q", e)
		}
	}
	// Verify no extra entries in the map that don't correspond to constants.
	if len(eventSeverity) != len(allEvents) {
		t.Errorf("eventSeverity has %d entries, but there are %d event constants", len(eventSeverity), len(allEvents))
	}
}

func TestEventSeverityValues(t *testing.T) {
	t.Parallel()
	validSeverities := map[string]bool{
		SeverityInfo:     true,
		SeverityWarning:  true,
		SeverityCritical: true,
	}
	for event, severity := range eventSeverity {
		if !validSeverities[severity] {
			t.Errorf("Severity(%q) = %q, not a valid severity level", event, severity)
		}
	}
}

// limitedEvents are the types a stranger can cause, or that record an attempt that changed
// nothing or a request of an identity provider. Their number per address is limited.
var limitedEvents = []string{
	EventAuthLoginFailed,
	EventAuthAccountLocked,
	EventAuthPasswordResetReq,
	EventAuthTokenReuseDetected,
	EventAuthClosedSessionRefresh,
	EventAuthDBSCProofInvalid,
	EventAuthAPIKeyUsedAfterRevoke,
	EventMFAChallengeRequested,
	EventMFAVerifyFailed,
	EventMFAChallengeExhausted,
	EventMFAEmailOTPRateLimited,
	EventMFARecoveryCodeFailed,
	EventMFAEnrollmentFailed,
	EventMFADisableBlocked,
	EventSCIMAuthFailed,
	EventSCIMAuthOrgMismatch,
	EventSCIMAuthDisabled,
	EventSCIMUserProvisioned,
	EventSCIMUserDeprovisioned,
	EventSCIMSoleOwnerProtected,
	EventSCIMExemptSuppressed,
	EventSCIMRateLimited,
}

// TestIsAction has every event type on one side: a type added to the package fails it until
// somebody has decided whether its events may be dropped.
func TestIsAction(t *testing.T) {
	t.Parallel()
	limited := make(map[string]bool, len(limitedEvents))
	for _, eventType := range limitedEvents {
		limited[eventType] = true
	}
	for eventType := range eventSeverity {
		if eventType == EventSecurityEventsLeftOut {
			continue // not given to Write: the writer stores it itself
		}
		if IsAction(eventType) == limited[eventType] {
			t.Errorf("%s: IsAction = %v and in limitedEvents = %v, want exactly one", eventType, IsAction(eventType), limited[eventType])
		}
	}
}
