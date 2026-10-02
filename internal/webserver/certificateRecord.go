package webserver

import (
	"net/http"
	"time"

	"github.com/tomaluca95/simple-ca/internal/pemhelper"
)

// certificateRecordResponse is the body of GET /ca/<id>/certificates/<serial>.
type certificateRecordResponse struct {
	Serial           string            `json:"serial"`
	Certificate      string            `json:"certificate"`
	Metadata         map[string]string `json:"metadata"`
	NotBefore        string            `json:"not_before"`
	NotAfter         string            `json:"not_after"`
	Status           string            `json:"status"`
	RevokedAt        string            `json:"revoked_at,omitempty"`
	RevocationReason string            `json:"revocation_reason,omitempty"`
}

// Certificate serves one certificate this CA issued, by decimal serial, with
// the metadata stored at issuance and its revocation status. The policy decides.
func (httpWrapper *httpWrapperType) Certificate(w http.ResponseWriter, r *http.Request) {
	// Answers say whether a certificate is revoked right now and carry
	// caller-supplied metadata: neither is for a cache to keep.
	w.Header().Set("Cache-Control", "no-store")
	serialValue := r.PathValue("serial")
	serial, valid := parseSerial(serialValue)
	if !valid {
		fail(w, http.StatusBadRequest, codeBadRequest, invalidSerialDetail)
		return
	}

	record, err := httpWrapper.oneCa.ReadCertificateRecord(r.Context(), requestPolicyInput(r), serial)
	if err != nil {
		httpWrapper.failWith(w, r, "reading a certificate", err)
		return
	}

	certificatePem, err := pemhelper.ToPem(record.Certificate)
	if err != nil {
		httpWrapper.logger.ErrorContext(r.Context(), "failed encoding a certificate", "err", err)
		fail(w, http.StatusInternalServerError, codeInternal, "unexpected error in reading the certificate")
		return
	}
	response := certificateRecordResponse{
		Serial:      record.Certificate.SerialNumber.String(),
		Certificate: string(certificatePem),
		Metadata:    record.Metadata,
		NotBefore:   record.Certificate.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:    record.Certificate.NotAfter.UTC().Format(time.RFC3339),
		Status:      "valid",
	}
	if response.Metadata == nil {
		response.Metadata = map[string]string{}
	}
	switch {
	case record.Revoked:
		response.Status = "revoked"
		response.RevokedAt = record.RevokedAt.Format(time.RFC3339)
		response.RevocationReason = record.RevocationReason
	case !record.Certificate.NotAfter.After(time.Now()):
		response.Status = "expired"
	}
	writeJSON(w, http.StatusOK, response)
}
