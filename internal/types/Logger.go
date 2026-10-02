package types

import (
	"context"
	"log/slog"
)

type requestIdCtxKey struct{}

// WithRequestId returns a context carrying the given request id, so that every
// log record emitted with this context is tagged with it.
func WithRequestId(ctx context.Context, requestId string) context.Context {
	return context.WithValue(ctx, requestIdCtxKey{}, requestId)
}

// RequestIdFromContext returns the request id previously stored with
// WithRequestId, or the empty string when there is none.
func RequestIdFromContext(ctx context.Context) string {
	requestId, _ := ctx.Value(requestIdCtxKey{}).(string)
	return requestId
}

// requestTracingHandler is a slog.Handler that copies the request id carried
// by the context onto every log record.
type requestTracingHandler struct {
	base slog.Handler
}

func (h requestTracingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.base.Enabled(ctx, level)
}

func (h requestTracingHandler) Handle(ctx context.Context, record slog.Record) error {
	if requestId := RequestIdFromContext(ctx); requestId != "" {
		record.AddAttrs(slog.String("request_id", requestId))
	}
	return h.base.Handle(ctx, record)
}

func (h requestTracingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return requestTracingHandler{base: h.base.WithAttrs(attrs)}
}

func (h requestTracingHandler) WithGroup(name string) slog.Handler {
	return requestTracingHandler{base: h.base.WithGroup(name)}
}

// NewLogHandler wraps a handler so that log records pick up the request id
// stored in the context.
func NewLogHandler(base slog.Handler) slog.Handler {
	return requestTracingHandler{base: base}
}
