package inline

import "context"

// Trace хранит только метки запроса. Handle заполняет их синхронно.
type Trace struct {
	Scope     string
	Limit     string
	Bridge    []string
	Coalesced bool
}

type traceKey struct{}

// WithTrace создаёт отдельную запись для одного вызова Handle.
func WithTrace(ctx context.Context) (context.Context, *Trace) {
	t := &Trace{}
	return context.WithValue(ctx, traceKey{}, t), t
}

func requestTrace(ctx context.Context) *Trace {
	t, _ := ctx.Value(traceKey{}).(*Trace)
	return t
}

func traceScope(ctx context.Context, scope string) {
	if t := requestTrace(ctx); t != nil {
		t.Scope = scope
	}
}

func traceLimit(ctx context.Context, reason string) {
	if t := requestTrace(ctx); t != nil {
		t.Limit = reason
	}
}

func traceBridge(ctx context.Context, operation string) {
	if t := requestTrace(ctx); t != nil {
		t.Bridge = append(t.Bridge, operation)
	}
}

func traceCoalesced(ctx context.Context) {
	if t := requestTrace(ctx); t != nil {
		t.Coalesced = true
	}
}
