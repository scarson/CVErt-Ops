// ABOUTME: Context-carried slog attributes for structured log correlation.
// ABOUTME: Middleware adds request_id, user_id and org_id; NewHandler writes them on every record.
package log

import (
	"context"
	"log/slog"
	"slices"
)

type ctxKey struct{}

// attrsFrom returns the attributes ctx carries.
func attrsFrom(ctx context.Context) []slog.Attr {
	if ctx == nil {
		return nil
	}
	attrs, _ := ctx.Value(ctxKey{}).([]slog.Attr)
	return attrs
}

// Enrich returns a copy of ctx whose log records carry key=value. A key ctx already
// carries takes the new value. ctx itself is not changed.
func Enrich(ctx context.Context, key string, value any) context.Context {
	attrs := slices.DeleteFunc(slices.Clone(attrsFrom(ctx)), func(a slog.Attr) bool { return a.Key == key })
	return context.WithValue(ctx, ctxKey{}, append(attrs, slog.Any(key, value)))
}

// handler adds the attributes carried by a record's context to the record before
// passing it to the wrapped handler.
type handler struct {
	next slog.Handler
	// keys are the attribute keys added with WithAttrs, which the context's
	// attributes must not repeat.
	keys map[string]bool
}

// NewHandler wraps next so that every record logged with a context (slog.InfoContext
// and the like) carries the attributes Enrich stored in that context. A key the
// record already sets, or that the logger was given with With, keeps the record's own
// value, so the output never holds a key twice. After WithGroup, the context's
// attributes are written inside the group, like the record's own.
func NewHandler(next slog.Handler) slog.Handler {
	return &handler{next: next}
}

func (h *handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	attrs := attrsFrom(ctx)
	if len(attrs) == 0 {
		return h.next.Handle(ctx, r)
	}
	present := make(map[string]bool, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		addWrittenKeys(present, a)
		return true
	})
	r = r.Clone()
	for _, a := range attrs {
		if !present[a.Key] && !h.keys[a.Key] {
			r.AddAttrs(a)
		}
	}
	return h.next.Handle(ctx, r)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	keys := make(map[string]bool, len(h.keys)+len(attrs))
	for k := range h.keys {
		keys[k] = true
	}
	for _, a := range attrs {
		addWrittenKeys(keys, a)
	}
	return &handler{next: h.next.WithAttrs(attrs), keys: keys}
}

// addWrittenKeys records the top-level keys that slog's handlers write for a,
// following their rules: an attribute with an empty key is dropped, an empty group
// is dropped, and a group with an empty key is written inline, so its members'
// keys are top-level.
func addWrittenKeys(keys map[string]bool, a slog.Attr) {
	v := a.Value.Resolve()
	if v.Kind() != slog.KindGroup {
		if a.Key != "" {
			keys[a.Key] = true
		}
		return
	}
	group := v.Group()
	if len(group) == 0 {
		return
	}
	if a.Key != "" {
		keys[a.Key] = true
		return
	}
	for _, member := range group {
		addWrittenKeys(keys, member)
	}
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	// Keys added before the group are outside it, so they cannot clash with
	// attributes written inside it.
	return &handler{next: h.next.WithGroup(name)}
}
