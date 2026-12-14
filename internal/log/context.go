// ABOUTME: Context-carried slog attributes for structured log correlation.
// ABOUTME: Middleware adds request_id, user_id and org_id; NewHandler writes them on every record.
package log

import (
	"context"
	"log/slog"
	"maps"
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
// value, and of two context attributes writing one key the one Enrich added last is
// kept (within one group, the later member). Keys are compared as slog's handlers
// write them: the members of a group with an empty key count as top-level keys. So for
// a next handler without ReplaceAttr, the context adds no top-level key that an
// attribute of the record, its logger or the context already writes.
//
// Only attribute keys are compared. The keys the next handler writes itself (time,
// level, msg, and source with AddSource) are not, nor are the function, file and line
// keys the JSON handler writes inline for a *slog.Source under an empty key, nor the
// dotted keys a text handler writes for group members: different attributes can
// flatten to the same key (a group a holding b.c, a group a.b holding c, and a
// literal a.b.c all write a.b.c). A context attribute named like one of these is
// written as well. A
// *slog.Source under an empty key counts as the key "", so a context attribute that
// writes it and another that writes "" clash, and the one checked later is dropped,
// although the JSON handler would write them under different keys.
//
// After WithGroup, the context's attributes are written inside the group, like the
// record's own.
//
// When the context carries attributes, the record's attributes and those given with
// With are resolved here and passed on resolved, so a LogValuer is evaluated once and
// the attribute keys checked are the attribute keys written, with the exceptions
// above. Parts slog's handlers would not write are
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
	taken := make(map[string]bool, len(h.keys)+r.NumAttrs()+len(attrs))
	maps.Copy(taken, h.keys)
	r.Attrs(func(a slog.Attr) bool {
		if a, ok := written(a); ok {
			addTopLevelKeys(taken, a)
			out.AddAttrs(a)
		}
		return true
	})
	// The context's attributes are checked newest first, so that of two writing the
	// same top-level key the one Enrich added last is kept, as Enrich does when it is
	// given one key twice. They are added in the order Enrich added them.
	var added []slog.Attr
	for _, a := range slices.Backward(attrs) {
		if a, ok := written(a); ok {
			if a, ok := claim(a, taken); ok {
				added = append(added, a)
			}
		}
	}
	slices.Reverse(added)
	out.AddAttrs(added...)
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
// value) is dropped, so is a nil or zero *slog.Source, and a group is written only if
// at least one of its members is. Leaving the dropped parts out also keeps clear of a
// fault in Go 1.27's JSON handler, which omits the separator after a group it drops.
//
// written drops one shape slog writes: a member that resolves to an empty group
// (only a LogValuer can produce one, since slog.GroupValue removes empty groups) is
// written by slog as nothing, yet counts as written, so a named group holding only
// such members appears as an empty group ("g":{} in JSON). written drops that group.
func written(a slog.Attr) (slog.Attr, bool) {
	a.Value = a.Value.Resolve()
	if a.Value.Kind() != slog.KindGroup {
		if src, ok := a.Value.Any().(*slog.Source); ok && (src == nil || *src == slog.Source{}) {
			return a, false
		}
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

// claim returns a, an attribute returned by written, without the parts that would
// write a top-level key already in taken, adds the keys of the parts it keeps to
// taken, and reports whether anything is left. A group with an empty key loses only
// its members whose keys are taken and keeps the rest: slog's handlers write each of
// its members as a top-level key of its own, so each member is checked as a separate
// attribute would be. Its members are checked last first, so of two writing one key
// the later is kept, and the kept members stay in their order.
func claim(a slog.Attr, taken map[string]bool) (slog.Attr, bool) {
	if a.Value.Kind() != slog.KindGroup || a.Key != "" {
		if taken[a.Key] {
			return a, false
		}
		taken[a.Key] = true
		return a, true
	}
	var members []slog.Attr
	for _, m := range slices.Backward(a.Value.Group()) {
		if m, ok := claim(m, taken); ok {
			members = append(members, m)
		}
	}
	slices.Reverse(members)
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
