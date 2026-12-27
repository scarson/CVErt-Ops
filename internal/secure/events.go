// ABOUTME: Central registry of security event type constants for the security event pipeline.
// ABOUTME: Used by security event writers, Prometheus metric labels, and admin API filters.
package secure

// Security event type constants. These are the canonical values stored in
// security_events.event_type and used as Prometheus metric labels.
const (
	EventAuthLoginFailed           = "auth.login_failed"
	EventAuthLoginSuccess          = "auth.login_success"
	EventAuthAccountLocked         = "auth.account_locked"
	EventAuthAccountUnlocked       = "auth.account_unlocked"
	EventAuthPasswordResetReq      = "auth.password_reset_requested"
	EventAuthPasswordChanged       = "auth.password_changed"
	EventAuthTokenReuseDetected    = "auth.token_reuse_detected"          //nolint:gosec // G101 false positive: event type label, not a credential
	EventAuthClosedSessionRefresh  = "auth.closed_session_refresh"        // a refresh token of a DBSC-confirmed, ended or idle-expired browser session. Details "confirmed" is true only for a session that is confirmed and not ended: the ended check comes first, so a confirmed session that was later ended reports false
	EventAuthDBSCProofInvalid      = "auth.dbsc_proof_invalid"            // a DBSC refresh proof that failed verification against the session's stored key; the refresh endpoint answers termination instructions and leaves the server session live. Details "session_id"
	EventAuthAPIKeyCreated         = "auth.api_key_created"               //nolint:gosec // G101 false positive: event type label, not a credential
	EventAuthAPIKeyUsedAfterRevoke = "auth.api_key_used_after_revocation" //nolint:gosec // G101 false positive: event type label, not a credential
	EventAdminUserDisabled         = "admin.user_disabled"
	EventAdminUserEnabled          = "admin.user_enabled"
	EventAdminOrgTierChanged       = "admin.org_tier_changed" // Details "previous_tier" and "tier"
	EventAdminOrgSuspended         = "admin.org_suspended"
	EventAdminOrgUnsuspended       = "admin.org_unsuspended"
	EventAdminDeliveryRetried      = "admin.delivery_retried" // one delivery; Details "delivery_id"
	EventAdminConfigReloaded       = "admin.config_reloaded"
	EventAdminBulkRetryTriggered   = "admin.bulk_retry_triggered"
	EventAdminReindexStarted       = "admin.reindex_started"  // Details "job_id"
	EventAdminFeedRunStarted       = "admin.feed_run_started" // Details "feed" and "job_id"
	EventAdminFeedPaused           = "admin.feed_paused"      // Details "feed"
	EventAdminFeedResumed          = "admin.feed_resumed"     // Details "feed"

	// MFA authentication events
	EventMFAChallengeRequested   = "mfa.challenge_requested"
	EventMFAVerifySuccess        = "mfa.verify_success"
	EventMFAVerifyFailed         = "mfa.verify_failed"
	EventMFAChallengeExhausted   = "mfa.challenge_exhausted"
	EventMFAEmailOTPRateLimited  = "mfa.email_otp_rate_limited"
	EventMFARememberDeviceIssued = "mfa.remember_device_issued"
	EventMFARememberDeviceUsed   = "mfa.remember_device_used"

	// Recovery code events
	EventMFARecoveryCodesGenerated = "mfa.recovery_codes_generated"
	EventMFARecoveryCodeUsed       = "mfa.recovery_code_used"
	EventMFARecoveryCodeFailed     = "mfa.recovery_code_failed"

	// Enrollment/management events
	EventMFAMethodEnrolled    = "mfa.method_enrolled"
	EventMFAMethodRemoved     = "mfa.method_removed"
	EventMFAAllMethodsRemoved = "mfa.all_methods_removed"
	EventMFAEnrollmentFailed  = "mfa.enrollment_failed"
	EventMFADisableBlocked    = "mfa.disable_blocked"

	// Admin action events
	EventMFAAdminReset                    = "mfa.admin_reset"
	EventMFAAdminRequireMember            = "mfa.admin_require_member"
	EventMFAAdminUnrequireMember          = "mfa.admin_unrequire_member"
	EventMFAOrgRequireAllEnabled          = "mfa.org_require_all_enabled"
	EventMFAOrgRequireAllDisabled         = "mfa.org_require_all_disabled"
	EventAuthPasswordResetForced          = "auth.password_reset_forced"
	EventAuthPasswordResetForcedCompleted = "auth.password_reset_forced_completed"

	// SCIM provisioning events
	EventSCIMAuthFailed         = "scim.auth_failed"
	EventSCIMAuthOrgMismatch    = "scim.auth_org_mismatch"
	EventSCIMAuthDisabled       = "scim.auth_disabled"
	EventSCIMTokenCreated       = "scim.token_created" //nolint:gosec // G101 false positive: event type label, not a credential
	EventSCIMTokenRotated       = "scim.token_rotated" //nolint:gosec // G101 false positive: event type label, not a credential
	EventSCIMUserProvisioned    = "scim.user_provisioned"
	EventSCIMUserDeprovisioned  = "scim.user_deprovisioned"
	EventSCIMSoleOwnerProtected = "scim.sole_owner_protected"
	EventSCIMExemptSuppressed   = "scim.exempt_suppressed"
	EventSCIMRateLimited        = "scim.rate_limited"

	// EventSecurityEventsLeftOut says how many events of one type were not stored, because of
	// their limit, a full queue or the database. Details "event_type", "count" and "since".
	EventSecurityEventsLeftOut = "security.events_left_out"
)

// Severity levels for security events.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// eventSeverity maps each event type to its default severity level.
var eventSeverity = map[string]string{
	EventAuthLoginFailed:                  SeverityInfo,
	EventAuthLoginSuccess:                 SeverityInfo,
	EventAuthAccountLocked:                SeverityWarning,
	EventAuthAccountUnlocked:              SeverityInfo,
	EventAuthPasswordResetReq:             SeverityInfo,
	EventAuthPasswordChanged:              SeverityInfo,
	EventAuthTokenReuseDetected:           SeverityCritical,
	EventAuthClosedSessionRefresh:         SeverityWarning,
	EventAuthDBSCProofInvalid:             SeverityWarning,
	EventAuthAPIKeyCreated:                SeverityInfo,
	EventAuthAPIKeyUsedAfterRevoke:        SeverityWarning,
	EventAdminUserDisabled:                SeverityWarning,
	EventAdminUserEnabled:                 SeverityInfo,
	EventAdminOrgTierChanged:              SeverityInfo,
	EventAdminOrgSuspended:                SeverityWarning,
	EventAdminOrgUnsuspended:              SeverityInfo,
	EventAdminDeliveryRetried:             SeverityInfo,
	EventAdminConfigReloaded:              SeverityInfo,
	EventAdminBulkRetryTriggered:          SeverityInfo,
	EventAdminReindexStarted:              SeverityInfo,
	EventAdminFeedRunStarted:              SeverityInfo,
	EventAdminFeedPaused:                  SeverityWarning,
	EventAdminFeedResumed:                 SeverityInfo,
	EventMFAChallengeRequested:            SeverityInfo,
	EventMFAVerifySuccess:                 SeverityInfo,
	EventMFAVerifyFailed:                  SeverityWarning,
	EventMFAChallengeExhausted:            SeverityWarning,
	EventMFAEmailOTPRateLimited:           SeverityWarning,
	EventMFARememberDeviceIssued:          SeverityInfo,
	EventMFARememberDeviceUsed:            SeverityInfo,
	EventMFARecoveryCodesGenerated:        SeverityInfo,
	EventMFARecoveryCodeUsed:              SeverityWarning,
	EventMFARecoveryCodeFailed:            SeverityWarning,
	EventMFAMethodEnrolled:                SeverityInfo,
	EventMFAMethodRemoved:                 SeverityInfo,
	EventMFAAllMethodsRemoved:             SeverityWarning,
	EventMFAEnrollmentFailed:              SeverityWarning,
	EventMFADisableBlocked:                SeverityWarning,
	EventMFAAdminReset:                    SeverityCritical,
	EventMFAAdminRequireMember:            SeverityInfo,
	EventMFAAdminUnrequireMember:          SeverityInfo,
	EventMFAOrgRequireAllEnabled:          SeverityInfo,
	EventMFAOrgRequireAllDisabled:         SeverityWarning,
	EventAuthPasswordResetForced:          SeverityCritical,
	EventAuthPasswordResetForcedCompleted: SeverityInfo,
	EventSCIMAuthFailed:                   SeverityWarning,
	EventSCIMAuthOrgMismatch:              SeverityWarning,
	EventSCIMAuthDisabled:                 SeverityWarning,
	EventSCIMTokenCreated:                 SeverityInfo,
	EventSCIMTokenRotated:                 SeverityInfo,
	EventSCIMUserProvisioned:              SeverityInfo,
	EventSCIMUserDeprovisioned:            SeverityInfo,
	EventSCIMSoleOwnerProtected:           SeverityWarning,
	EventSCIMExemptSuppressed:             SeverityWarning,
	EventSCIMRateLimited:                  SeverityWarning,
	EventSecurityEventsLeftOut:            SeverityWarning,
}

// actions holds the event types that record what a signed-in person did, a completed sign-in
// included. EventWriter never drops them. Every other type can be caused by somebody who is
// not signed in, or records an attempt that changed nothing or an identity provider's request,
// except EventSecurityEventsLeftOut, which only the EventWriter itself stores.
var actions = map[string]bool{
	EventAuthLoginSuccess:                 true,
	EventAuthAccountUnlocked:              true,
	EventAuthPasswordChanged:              true,
	EventAuthPasswordResetForced:          true,
	EventAuthPasswordResetForcedCompleted: true,
	EventAuthAPIKeyCreated:                true,
	EventAdminUserDisabled:                true,
	EventAdminUserEnabled:                 true,
	EventAdminOrgTierChanged:              true,
	EventAdminOrgSuspended:                true,
	EventAdminOrgUnsuspended:              true,
	EventAdminDeliveryRetried:             true,
	EventAdminConfigReloaded:              true,
	EventAdminBulkRetryTriggered:          true,
	EventAdminReindexStarted:              true,
	EventAdminFeedRunStarted:              true,
	EventAdminFeedPaused:                  true,
	EventAdminFeedResumed:                 true,
	EventMFAVerifySuccess:                 true,
	EventMFARememberDeviceIssued:          true,
	EventMFARememberDeviceUsed:            true,
	EventMFARecoveryCodesGenerated:        true,
	EventMFARecoveryCodeUsed:              true,
	EventMFAMethodEnrolled:                true,
	EventMFAMethodRemoved:                 true,
	EventMFAAllMethodsRemoved:             true,
	EventMFAAdminReset:                    true,
	EventMFAAdminRequireMember:            true,
	EventMFAAdminUnrequireMember:          true,
	EventMFAOrgRequireAllEnabled:          true,
	EventMFAOrgRequireAllDisabled:         true,
	EventSCIMTokenCreated:                 true,
	EventSCIMTokenRotated:                 true,
}

// IsAction reports whether events of the type record what a signed-in person did.
func IsAction(eventType string) bool { return actions[eventType] }

// Severity returns the default severity level for the given event type.
func Severity(eventType string) (string, bool) {
	s, ok := eventSeverity[eventType]
	return s, ok
}
