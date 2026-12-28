// ABOUTME: Tests for security event constants — verifies EventSeverity map is exhaustive.
// ABOUTME: Catches an event constant without a severity entry, or not decided to be an action or not.
package secure

import (
	"errors"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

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

// TestLogWriteFailure_DetailsInTextFormat: a value in the details, such as the name of an API
// key, cannot look like a detail of its own.
func TestLogWriteFailure_DetailsInTextFormat(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.TextLog, nil)
	logWriteFailure(t.Context(), Event{ //nolint:exhaustruct // test: only what the record shows
		Type: "test", Severity: SeverityInfo, Details: map[string]any{"key_name": "ci role:owner", "role": "viewer"},
	}, errors.New("refused"))
	const want = `details="{\"key_name\":\"ci role:owner\",\"role\":\"viewer\"}"`
	if !strings.Contains(logs.String(), want) {
		t.Errorf("log = %s, want it to hold %s", logs.String(), want)
	}
}
