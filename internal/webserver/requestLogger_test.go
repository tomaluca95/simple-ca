package webserver

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

var uuidV4Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// A request id is echoed into every log line of its request, so it may only be
// made of characters that cannot break a line or a quoted value.
func TestIsRequestIdText(t *testing.T) {
	expectRequestIds(t, true,
		"trace", "123456", "req777ABC", "ABCDEF0123456789", "trace-123",
		"3f0c2b9e7d414a6e9c581e2d7b6a0f93", "3f0c2b9e-7d41-4a6e-9c58-1e2d7b6a0f93")
	expectRequestIds(t, false, "", "trace_123", "trace 123", `trace"123`, "trace\n123")
}

func expectRequestIds(t *testing.T, acceptable bool, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if isRequestIdText(id) != acceptable {
			t.Errorf("isRequestIdText(%q) = %v", id, !acceptable)
		}
	}
}

func TestMaxRequestIdLengthMatchesACanonicalUuid(t *testing.T) {
	if len("3f0c2b9e-7d41-4a6e-9c58-1e2d7b6a0f93") > maxRequestIdLength {
		t.Errorf("maxRequestIdLength = %d, want at least a canonical UUID", maxRequestIdLength)
	}
	if len("01ARZ3NDEKTSV4RRFFQ69G5FAV") > maxRequestIdLength {
		t.Errorf("maxRequestIdLength = %d, want at least a ULID", maxRequestIdLength)
	}
}

func TestNewRequestIdIsUuidV4(t *testing.T) {
	for i := 0; i < 50; i++ {
		if id := newRequestId(); !uuidV4Pattern.MatchString(id) {
			t.Fatalf("newRequestId() = %q, want a UUID v4", id)
		}
	}
}

// A panicking handler answers 500 and the access log records that status.
func TestRequestLoggerTurnsAPanicIntoA500(t *testing.T) {
	var logOutput bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logOutput, nil))
	handler := requestLogger(logger, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", recorder.Code)
	}
	if log := logOutput.String(); !strings.Contains(log, "handler panicked") || !strings.Contains(log, "status=500") {
		t.Fatalf("log %q lacks the panic or the 500", log)
	}
}
