package webserver

import (
	"errors"
	"log/slog"
	"math/big"
	"net/http"

	"github.com/tomaluca95/simple-ca/internal/caissuingprocess"
	"github.com/tomaluca95/simple-ca/internal/opa"
)

// errorAnswer is how an error of the CA is answered: a status, a code, and
// a detail (empty: the error's own text).
type errorAnswer struct {
	err    error
	status int
	code   string
	detail string
}

// The detail of a refused revocation does not say why: which certificate a
// serial names, and which one is this CA's own, are not the client's to learn.
const notRevocableDetail = "certificate cannot be revoked"

// errorAnswers answers every error the CA refuses a request with; the first
// match wins and anything else is an internal error.
var errorAnswers = []errorAnswer{
	{opa.ErrNotAuthorized, http.StatusForbidden, codeNotAuthorized, ""},
	{opa.ErrUnavailable, http.StatusServiceUnavailable, codePolicyUnavailable, "the authorization policy is unavailable"},
	{caissuingprocess.ErrInvalidCsr, http.StatusBadRequest, codeInvalidCsr, ""},
	{caissuingprocess.ErrInvalidLifetime, http.StatusBadRequest, codeInvalidLifetime, ""},
	{caissuingprocess.ErrInvalidMetadata, http.StatusBadRequest, codeInvalidMetadata, ""},
	{caissuingprocess.ErrInvalidIdempotencyKey, http.StatusBadRequest, codeBadRequest, ""},
	{caissuingprocess.ErrIdempotencyKeyReused, http.StatusUnprocessableEntity, codeIdempotencyKeyReused, "Idempotency-Key already used for a different request"},
	{caissuingprocess.ErrCaRevoked, http.StatusConflict, codeCaRevoked, "this CA is revoked"},
	{caissuingprocess.ErrUnknownSerial, http.StatusNotFound, codeNotFound, "certificate serial not found"},
	// Only reached once the policy allowed the revocation, so the caller is
	// one entitled to know the certificate's state.
	{caissuingprocess.ErrAlreadyRevoked, http.StatusConflict, codeAlreadyRevoked, "already revoked"},
	{caissuingprocess.ErrCertificateNotIssuedByThisCa, http.StatusConflict, codeNotRevocable, notRevocableDetail},
	{caissuingprocess.ErrCannotRevokeCaCertificate, http.StatusConflict, codeNotRevocable, notRevocableDetail},
	{caissuingprocess.ErrRevokeSerialMismatch, http.StatusConflict, codeNotRevocable, notRevocableDetail},
}

// failWith answers err, met while doing what ("signing a CSR"), from
// errorAnswers. A refusal is logged as a warning, a failure as an error.
func (httpWrapper *httpWrapperType) failWith(w http.ResponseWriter, r *http.Request, what string, err error) {
	answerFailure(httpWrapper.logger, w, r, what, err)
}

func answerFailure(logger *slog.Logger, w http.ResponseWriter, r *http.Request, what string, err error) {
	for _, answer := range errorAnswers {
		if errors.Is(err, answer.err) {
			level := slog.LevelWarn
			if answer.status >= http.StatusInternalServerError {
				level = slog.LevelError
			}
			logger.Log(r.Context(), level, "refused "+what, "err", err)
			detail := answer.detail
			if detail == "" {
				detail = err.Error()
			}
			fail(w, answer.status, answer.code, detail)
			return
		}
	}
	logger.ErrorContext(r.Context(), "failed "+what, "err", err)
	fail(w, http.StatusInternalServerError, codeInternal, "unexpected error in "+what)
}

// maxSerialLength is the most characters a serial can have: a certificate
// serial is 128 bits, 39 decimal digits.
const maxSerialLength = 40

// parseSerial reads a serial the one way a client writes it: a positive
// decimal integer with no sign or leading zero, at most maxSerialLength
// digits. The length is checked first, so a longer value never buys big.Int
// work.
func parseSerial(value string) (*big.Int, bool) {
	if len(value) > maxSerialLength {
		return nil, false
	}
	serial, isInt := new(big.Int).SetString(value, 10)
	if !isInt || serial.Sign() <= 0 || serial.String() != value {
		return nil, false
	}
	return serial, true
}

const invalidSerialDetail = "serial must be a positive decimal integer of at most 40 digits, without leading zeros"
