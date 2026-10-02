package webserver

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/tomaluca95/simple-ca/internal/types"
)

const (
	// maxRequestIdLength is the most characters a request id can have: a UUID
	// is 36 characters and a ULID 26, so nothing longer can name a request.
	// Without this bound the client decides how big a log line gets, and every
	// record of the request repeats the header verbatim.
	maxRequestIdLength = 36
)

// requestLogger gives every request an id, so every log record of the request carries the
// same request_id, logs it once answered, and turns a panicking handler into a 500. The id is
// the client's X-Request-ID when it is letters, digits and hyphens (a UUID passes as it is), a
// fresh UUID otherwise; one longer than maxRequestIdLength is refused with a 400 before
// anything logs it. The id used is returned in the X-Request-ID response header.
func requestLogger(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestId := r.Header.Get("X-Request-ID")
		tooLong := len(requestId) > maxRequestIdLength
		if tooLong || !isRequestIdText(requestId) {
			// A request id too long to exist is refused before anything logs it:
			// the client-controlled value never reaches a log record.
			requestId = newRequestId()
		}
		w.Header().Set("X-Request-ID", requestId)
		r = r.WithContext(types.WithRequestId(r.Context(), requestId))
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		startedAt := time.Now()
		defer logRequest(logger, r, recorder, startedAt)
		if tooLong {
			fail(recorder, http.StatusBadRequest, codeBadRequest, "X-Request-ID too long")
			return
		}
		next.ServeHTTP(recorder, r)
	})
}

// logRequest logs the answered request; it is deferred, so a panic is recovered here and
// answered with a 500 when nothing was written yet.
func logRequest(logger *slog.Logger, r *http.Request, recorder *statusRecorder, startedAt time.Time) {
	if recovered := recover(); recovered != nil {
		if recovered == http.ErrAbortHandler {
			panic(recovered)
		}
		logger.ErrorContext(r.Context(), "handler panicked", "panic", recovered)
		if !recorder.written {
			recorder.ResponseWriter.WriteHeader(http.StatusInternalServerError)
		}
		recorder.status = http.StatusInternalServerError
	}
	logger.InfoContext(r.Context(), "http request",
		"method", r.Method,
		"remote_addr", r.RemoteAddr,
		"path", r.URL.Path,
		"status", recorder.status,
		"duration", time.Since(startedAt),
	)
}

// statusRecorder remembers the status a handler answered with, for the log.
type statusRecorder struct {
	http.ResponseWriter
	status  int
	written bool
}

func (recorder *statusRecorder) WriteHeader(status int) {
	if !recorder.written {
		recorder.status, recorder.written = status, true
	}
	recorder.ResponseWriter.WriteHeader(status)
}

func (recorder *statusRecorder) Write(body []byte) (int, error) {
	recorder.written = true
	return recorder.ResponseWriter.Write(body)
}

func newRequestId() string {
	randomBytes := make([]byte, 16)
	if _, err := rand.Read(randomBytes); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	randomBytes[6] = (randomBytes[6] & 0x0f) | 0x40 // version 4
	randomBytes[8] = (randomBytes[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x",
		randomBytes[0:4], randomBytes[4:6], randomBytes[6:8], randomBytes[8:10], randomBytes[10:16])
}

// isRequestIdText reports whether s is a non-empty run of letters, digits and
// hyphens: enough for a UUID, a ULID or a plain token, and nothing that could
// change the shape of a log line. No shape beyond that is enforced: the id
// only has to name a request for correlation.
func isRequestIdText(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '-') {
			return false
		}
	}
	return true
}
