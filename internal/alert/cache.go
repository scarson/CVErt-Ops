// ABOUTME: In-memory compiled rule cache for the alert evaluator.
// ABOUTME: Thread-safe; an entry is used only for the stored state of the rule it was compiled from.
package alert

import (
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

type cacheKey struct {
	ruleID     uuid.UUID
	dslVersion int
}

// cachedRule is a compiled rule and the updated_at of the stored rule it was compiled from.
type cachedRule struct {
	updatedAt time.Time
	compiled  *dsl.CompiledRule
}

// RuleCache caches compiled DSL rules to avoid recompiling on each evaluation. Every
// process that evaluates rules has its own, and an edit evicts the rule only in the process
// that handled it, so an entry is valid only for the updated_at it was compiled from.
// Eviction frees memory. No TTL.
type RuleCache struct {
	mu    sync.RWMutex
	rules map[cacheKey]cachedRule
}

// NewRuleCache returns an empty rule cache.
func NewRuleCache() *RuleCache {
	return &RuleCache{rules: make(map[cacheKey]cachedRule)}
}

// Get returns the compiled rule for (ruleID, dslVersion), or (nil, false) if none is cached
// for the rule as it was stored at updatedAt.
func (c *RuleCache) Get(ruleID uuid.UUID, dslVersion int, updatedAt time.Time) (*dsl.CompiledRule, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	r, ok := c.rules[cacheKey{ruleID, dslVersion}]
	if !ok || !r.updatedAt.Equal(updatedAt) {
		return nil, false
	}
	return r.compiled, true
}

// Set stores the rule compiled from the row last changed at updatedAt, in place of any
// earlier one.
func (c *RuleCache) Set(ruleID uuid.UUID, dslVersion int, updatedAt time.Time, rule *dsl.CompiledRule) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rules[cacheKey{ruleID, dslVersion}] = cachedRule{updatedAt, rule}
}

// Evict removes all cached versions of ruleID. Call on rule update or delete.
func (c *RuleCache) Evict(ruleID uuid.UUID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.rules {
		if k.ruleID == ruleID {
			delete(c.rules, k)
		}
	}
}
