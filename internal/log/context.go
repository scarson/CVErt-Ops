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
// value, so for a next handler without ReplaceAttr the output never holds a top-level
// key twice. After WithGroup, the context's attributes are written inside the group,
// like the record's own.
//
// When the context carries attributes, the record's attributes and those given with
// With are resolved here and passed on resolved, so a LogValuer is evaluated once and
// the keys checked are the keys written. Parts slog's handlers would not write are
// left out (see written).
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
	out := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	present := make(map[string]bool, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		if a, ok := written(a); ok {
			addTopLevelKeys(present, a)
			out.AddAttrs(a)
		}
		return true
	})
	for _, a := range attrs {
		if !present[a.Key] && !h.keys[a.Key] {
			out.AddAttrs(a)
		}
	}
	return h.next.Handle(ctx, out)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	keys := make(map[string]bool, len(h.keys)+len(attrs))
	for k := range h.keys {
		keys[k] = true
	}
	kept := make([]slog.Attr, 0, len(attrs))
	for _, a := range attrs {
		if a, ok := written(a); ok {
			addTopLevelKeys(keys, a)
			kept = append(kept, a)
		}
	}
	return &handler{next: h.next.WithAttrs(kept), keys: keys}
}

// written resolves a, and every member of a group, as slog's handlers do before
// writing, and returns it without the parts they would not write, reporting whether
// they write anything for it. Their rules: an empty attribute (empty key and zero
// value) is dropped, and a group is written only if at least one of its members is.
// Leaving the dropped parts out also keeps clear of a fault in Go 1.27's JSON
// handler, which omits the separator after a group it drops.
func written(a slog.Attr) (slog.Attr, bool) {
	a.Value = a.Value.Resolve()
	if a.Value.Kind() != slog.KindGroup {
		return a, a.Key != "" || a.Value.Kind() != slog.KindAny || a.Value.Any() != nil
	}
	var members []slog.Attr
	for _, m := range a.Value.Group() {
		if m, ok := written(m); ok {
			members = append(members, m)
		}
	}
	a.Value = slog.GroupValue(members...)
	return a, len(members) > 0
}

// addTopLevelKeys records the top-level keys slog's handlers write for an attribute
// returned by written: its own key, or for a group with an empty key, which they
// write inline, its members' keys.
func addTopLevelKeys(keys map[string]bool, a slog.Attr) {
	if a.Value.Kind() == slog.KindGroup && a.Key == "" {
		for _, m := range a.Value.Group() {
			addTopLevelKeys(keys, m)
		}
		return
	}
	keys[a.Key] = true
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	// Keys added before the group are outside it, so they cannot clash with
	// attributes written inside it.
	return &handler{next: h.next.WithGroup(name)}
}
