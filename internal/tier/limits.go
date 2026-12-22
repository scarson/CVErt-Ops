// ABOUTME: Pre-defined tier limit and feature flag defaults for all gated resources.
// ABOUTME: Single source of truth — handlers resolve via Resolver.ResolveInt/ResolveBool.
package tier

// IntLimitDef defines the per-tier defaults for an integer limit.
type IntLimitDef struct {
	Key        string
	Free       int
	Pro        int
	Enterprise int
}

// BoolFlagDef defines the per-tier defaults for a boolean feature flag.
type BoolFlagDef struct {
	Key        string
	Free       bool
	Pro        bool
	Enterprise bool
}

// Unlimited is an integer limit that does not apply. A handler treats every negative limit
// the same way.
const Unlimited = -1

// Pre-defined tier limits and feature flags. Values here are the single source
// of truth — gating handlers and the tier endpoint both resolve through these.
var (
	LimitAlertRules = IntLimitDef{"max_alert_rules", 5, 50, -1}
	LimitWatchlists = IntLimitDef{"max_watchlists", 3, 20, -1}
	LimitMembers    = IntLimitDef{"max_members", 5, 25, -1}
	LimitAPIRate    = IntLimitDef{"api_rate_limit", 60, 300, 1000}

	FlagChannelsEmail   = BoolFlagDef{"channels_email", false, true, true}
	FlagChannelsWebhook = BoolFlagDef{"channels_webhook", true, true, true}
)

// ResolveInt resolves an integer limit using the pre-defined defaults.
func (r *Resolver) ResolveInt(def IntLimitDef) int {
	return r.IntLimit(def.Key, def.Free, def.Pro, def.Enterprise)
}

// APIRatePerMinute returns the org's API rate limit in requests a minute, or Unlimited when
// an override is negative. An override of 0 gives the tier's default: 0 is a usable count of
// rules, watchlists or members, but a rate of 0 would refuse every request for ever.
func (r *Resolver) APIRatePerMinute() int {
	perMinute := r.ResolveInt(LimitAPIRate)
	if perMinute == 0 {
		perMinute = (&Resolver{Tier: r.Tier}).ResolveInt(LimitAPIRate)
	}
	return max(perMinute, Unlimited)
}

// ResolveBool resolves a boolean flag using the pre-defined defaults.
func (r *Resolver) ResolveBool(def BoolFlagDef) bool {
	return r.BoolFlag(def.Key, def.Free, def.Pro, def.Enterprise)
}
