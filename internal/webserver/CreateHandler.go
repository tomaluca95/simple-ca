package webserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/tomaluca95/simple-ca/internal/caissuingprocess"
	"github.com/tomaluca95/simple-ca/internal/pemhelper"
	"github.com/tomaluca95/simple-ca/internal/types"
	"github.com/tomaluca95/simple-ca/strict"
	"github.com/tomaluca95/simple-ca/x509view"
)

func CreateHandler(
	ctx context.Context,
	logger *slog.Logger,
	configFile types.ConfigFileType,
) (http.Handler, error) {
	// The data directory lock is held for the whole process lifetime. The
	// returned unlock is deliberately dropped: LockDataDirectory keeps the lock
	// file itself reachable, so the lock cannot be released by a garbage
	// collection behind our back, and the operating system releases it when
	// the server exits.
	cas, _, err := caissuingprocess.Open(ctx, logger, configFile)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	for _, caId := range configFile.CaIdsParentsFirst() {
		oneCa := cas[caId]
		httpWrapper := &httpWrapperType{oneCa: oneCa, logger: logger.With("ca_id", caId)}

		// The CRL written at load would be the only one this server publishes
		// until the first revoke, and it expires crl_ttl after that. It is kept
		// fresh until the caller cancels ctx, which is what stops it on
		// shutdown.
		go oneCa.KeepCrlFreshUntilDone(ctx)

		prefix := "/ca/" + caId
		mux.HandleFunc("GET "+prefix+"/ca.pem", httpWrapper.CaPem)
		mux.HandleFunc("GET "+prefix+"/chain.pem", httpWrapper.ChainPem)
		mux.HandleFunc("GET "+prefix+"/root.pem", httpWrapper.RootPem)
		mux.HandleFunc("GET "+prefix+"/crl.pem", httpWrapper.CrlPem)
		mux.HandleFunc("POST "+prefix+"/sign", httpWrapper.Sign)
		mux.HandleFunc("POST "+prefix+"/revoke", httpWrapper.Revoke)
		mux.HandleFunc("GET "+prefix+"/certificates/{serial}", httpWrapper.Certificate)
	}
	if configFile.HttpServer != nil && configFile.HttpServer.DiscoveryPolicy != nil {
		discovery := &discoveryHandler{
			logger: logger,
			policy: *configFile.HttpServer.DiscoveryPolicy,
			cas:    cas,
		}
		mux.HandleFunc("GET "+discoveryRoute, discovery.Index)
	}

	// base_context_path serves every route under a path prefix, so an upstream
	// proxy can forward the full public URI without rewriting it. Empty keeps
	// the bare routes. The http_server block is optional here: the listener is
	// opened by main, which refuses a missing block before serving.
	var handler http.Handler = mux
	if configFile.HttpServer != nil && configFile.HttpServer.BaseContextPath != "" {
		handler = http.StripPrefix(configFile.HttpServer.BaseContextPath, mux)
	}

	return requestLogger(logger, handler), nil
}

type httpWrapperType struct {
	oneCa *caissuingprocess.OneCaType

	logger *slog.Logger
}

const (
	pemContentType = "application/x-pem-file"
	// pemChainContentType is the RFC 8555 media type of a leaf followed by
	// its chain.
	pemChainContentType = "application/pem-certificate-chain"
	// crlNextUpdateHeader carries the CRL's own expiry, in ISO 8601: the
	// moment the served list stops being authoritative, which is what a client
	// needs to know to decide whether the copy it holds may still be trusted.
	crlNextUpdateHeader = "X-Crl-Next-Update"
	// idempotencyKeyHeader names a sign request, so a retry gets the
	// certificate the first attempt produced.
	idempotencyKeyHeader = "Idempotency-Key"
	// maxRequestBytes caps a sign or revoke request body.
	maxRequestBytes = 32 * 1024
)

// The stable codes of an error answer, {"error": code, "detail": message}:
// the code is for programs, the detail for people.
const (
	codeBadRequest           = "bad_request"
	codeInvalidCsr           = "invalid_csr"
	codeInvalidLifetime      = "invalid_lifetime"
	codeInvalidMetadata      = "invalid_metadata"
	codeIdempotencyKeyReused = "idempotency_key_reused"
	codeNotAuthorized        = "not_authorized"
	codePolicyUnavailable    = "policy_unavailable"
	codeCaRevoked            = "ca_revoked"
	codeNotFound             = "not_found"
	codeAlreadyRevoked       = "already_revoked"
	codeNotRevocable         = "not_revocable"
	codeInternal             = "internal_error"
)

func fail(w http.ResponseWriter, status int, code, detail string) {
	writeJSON(w, status, map[string]string{"error": code, "detail": detail})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal_error","detail":"unexpected error in encoding the answer"}`)
	}
	writeBody(w, status, "application/json; charset=utf-8", body)
}

func writeBody(w http.ResponseWriter, status int, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (httpWrapper *httpWrapperType) servePem(w http.ResponseWriter, r *http.Request, what string, read func() ([]byte, error)) {
	fileContent, err := read()
	if err != nil {
		httpWrapper.logger.ErrorContext(r.Context(), "failed encoding "+what, "err", err)
		fail(w, http.StatusInternalServerError, codeInternal, "unexpected error in getting "+what)
		return
	}
	writeBody(w, http.StatusOK, pemContentType, fileContent)
}

// CaPem serves this CA's own certificate.
func (httpWrapper *httpWrapperType) CaPem(w http.ResponseWriter, r *http.Request) {
	httpWrapper.servePem(w, r, "the CA certificate", httpWrapper.oneCa.CertificatePem)
}

// ChainPem serves what a client appends to a leaf of this CA: this CA's
// certificate and its ancestors', without the root. A root's chain is empty.
func (httpWrapper *httpWrapperType) ChainPem(w http.ResponseWriter, r *http.Request) {
	httpWrapper.servePem(w, r, "the chain", httpWrapper.oneCa.ChainPem)
}

// RootPem serves the root this CA chains to.
func (httpWrapper *httpWrapperType) RootPem(w http.ResponseWriter, r *http.Request) {
	httpWrapper.servePem(w, r, "the root certificate", httpWrapper.oneCa.RootPem)
}

func (httpWrapper *httpWrapperType) CrlPem(w http.ResponseWriter, r *http.Request) {
	fileContent, fileModTime, err := httpWrapper.oneCa.GetCrlPemAndModTime()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// The CRL file is missing: removed by hand, or simply absent from a
			// restored data directory. Answer with No Content: a distinct,
			// honest answer for "there is no CRL body", which a client cannot
			// mistake for "nothing is revoked" the way it could a 200 with an
			// empty body.
			w.WriteHeader(http.StatusNoContent)
			return
		}
		httpWrapper.logger.ErrorContext(r.Context(), "failed reading the CRL", "err", err)
		fail(w, http.StatusInternalServerError, codeInternal, "unexpected error in reading the CRL")
		return
	}

	// A stored CRL copy may be kept but is never fresh: a client reusing it without asking
	// trusts a revocation list of unknown age. no-cache forces revalidation, must-revalidate
	// forbids the stored copy while the server cannot confirm it, and the strong ETag plus
	// Last-Modified make that revalidation a body-less 304. No Expires. The expiry header is
	// the CRL's own nextUpdate (RFC 3339), not the clock.
	nextUpdate, err := crlNextUpdate(fileContent)
	if err != nil {
		httpWrapper.logger.ErrorContext(r.Context(), "failed parsing the CRL", "err", err)
		fail(w, http.StatusInternalServerError, codeInternal, "unexpected error in reading the CRL")
		return
	}

	digest := sha256.Sum256(fileContent)
	w.Header().Set("ETag", `"`+hex.EncodeToString(digest[:])+`"`)
	w.Header().Set("Cache-Control", "no-cache, must-revalidate")
	w.Header().Set("Content-Type", pemContentType)
	w.Header().Set(crlNextUpdateHeader, nextUpdate.UTC().Format(time.RFC3339))

	// "Not changed" is only an honest answer while the copy the client holds
	// is still authoritative. A CRL past its nextUpdate is unchanged and
	// useless at once, and a 304 would leave the client trusting a list that
	// has expired, so an expired CRL is always served whole.
	if !nextUpdate.After(time.Now()) {
		httpWrapper.logger.WarnContext(
			r.Context(),
			"serving a CRL that is past its nextUpdate",
			"next_update", nextUpdate.UTC().Format(time.RFC3339),
			"path", r.URL.Path,
		)
		r = r.Clone(r.Context())
		r.Header.Del("If-None-Match")
		r.Header.Del("If-Modified-Since")
	}
	http.ServeContent(w, r, "", fileModTime, bytes.NewReader(fileContent))
}

// crlNextUpdate reads the moment a served CRL stops being authoritative out of
// the CRL itself. A CRL that has expired is still a well-formed document, and
// only its NextUpdate says how long it was worth.
func crlNextUpdate(crlPem []byte) (time.Time, error) {
	pemBlock, _ := pem.Decode(crlPem)
	if pemBlock == nil {
		return time.Time{}, errors.New("the CRL file holds no PEM block")
	}
	crlInfo, err := x509.ParseRevocationList(pemBlock.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return crlInfo.NextUpdate, nil
}

// decodeJsonRequest reads a request body of at most maxRequestBytes holding
// exactly one JSON object with only the fields of target.
func decodeJsonRequest(w http.ResponseWriter, r *http.Request, target any) bool {
	defer r.Body.Close()
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)

	if err := strict.DecodeJSON(r.Body, target); errors.Is(err, caissuingprocess.ErrInvalidMetadata) {
		fail(w, http.StatusBadRequest, codeInvalidMetadata, err.Error())
		return false
	} else if err != nil {
		fail(w, http.StatusBadRequest, codeBadRequest, "invalid request payload: "+err.Error())
		return false
	}
	return true
}

// requestPolicyInput is what every policy learns about the HTTP request.
func requestPolicyInput(r *http.Request) map[string]any {
	input := map[string]any{
		"runtime":       "http",
		"remote_addr":   r.RemoteAddr,
		"authorization": r.Header.Get("Authorization"),
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		input["client_certificate"] = x509view.FromCertificate(r.TLS.PeerCertificates[0])
	}
	return input
}

type signRequest struct {
	Csr      string                    `json:"csr"`
	NotAfter string                    `json:"not_after"`
	Metadata caissuingprocess.Metadata `json:"metadata"`
}

// Sign signs the CSR in the request and answers with the certificate followed
// by this CA's chain, the root excluded. With an Idempotency-Key header, a
// repeated request answers with the certificate the first one produced.
func (httpWrapper *httpWrapperType) Sign(w http.ResponseWriter, r *http.Request) {
	var request signRequest
	if !decodeJsonRequest(w, r, &request) {
		return
	}

	csrContent := []byte(strings.TrimSpace(request.Csr))
	if len(csrContent) == 0 {
		fail(w, http.StatusBadRequest, codeBadRequest, "csr is required")
		return
	}

	notAfter, err := time.Parse(time.RFC3339Nano, request.NotAfter)
	if err != nil {
		fail(w, http.StatusBadRequest, codeBadRequest, "not_after is required, an RFC 3339 timestamp such as 2026-01-02T15:04:05Z")
		return
	}

	var idempotencyKey *string
	if _, present := r.Header[idempotencyKeyHeader]; present {
		idempotencyKey = new(r.Header.Get(idempotencyKeyHeader))
	}
	pemBytes, err := httpWrapper.oneCa.SignCsrPem(r.Context(), requestPolicyInput(r), idempotencyKey, csrContent, notAfter, request.Metadata)
	if err != nil {
		httpWrapper.failWith(w, r, "signing a CSR", err)
		return
	}

	chainPem, err := httpWrapper.oneCa.ChainPem()
	if err != nil {
		httpWrapper.logger.ErrorContext(r.Context(), "failed encoding the chain", "err", err)
		fail(w, http.StatusInternalServerError, codeInternal, "unexpected error in signing the CSR")
		return
	}
	writeBody(w, http.StatusOK, pemChainContentType, append(pemBytes, chainPem...))
}

type revokeRequest struct {
	Serial      string `json:"serial"`
	Certificate string `json:"certificate"`
	Reason      string `json:"reason"`
}

// Revoke revokes one certificate this CA issued, named either by its decimal
// serial or by the certificate itself, with an optional RFC 5280 reason. A
// serial names the file to read, so it is checked against the certificate in
// it; a certificate is its own serial, so there is nothing to disagree with.
// An intermediate is revoked through its parent, like any other certificate
// the parent issued.
func (httpWrapper *httpWrapperType) Revoke(w http.ResponseWriter, r *http.Request) {
	var request revokeRequest
	if !decodeJsonRequest(w, r, &request) {
		return
	}

	reason, err := caissuingprocess.ParseRevocationReason(request.Reason)
	if err != nil {
		fail(w, http.StatusBadRequest, codeBadRequest, err.Error())
		return
	}

	serialValue := request.Serial
	certificateContent := []byte(strings.TrimSpace(request.Certificate))
	if (serialValue == "") == (len(certificateContent) == 0) {
		fail(w, http.StatusBadRequest, codeBadRequest, "exactly one of serial and certificate is required")
		return
	}

	if serialValue != "" {
		serial, valid := parseSerial(serialValue)
		if !valid {
			fail(w, http.StatusBadRequest, codeBadRequest, invalidSerialDetail)
			return
		}
		httpWrapper.logger.DebugContext(r.Context(), "revoke request by serial", "serial", serialValue, "reason", reason.String())
		httpWrapper.revokeAnswer(w, r, httpWrapper.oneCa.RevokeSerial(r.Context(), requestPolicyInput(r), serial, reason))
		return
	}

	issuedCertificate, err := pemhelper.FromPemToCertificate(certificateContent)
	if err != nil {
		httpWrapper.logger.WarnContext(r.Context(), "refused to revoke: unparseable certificate", "err", err)
		fail(w, http.StatusBadRequest, codeBadRequest, "certificate is not a PEM certificate: "+err.Error())
		return
	}
	httpWrapper.logger.DebugContext(r.Context(), "revoke request by certificate", "serial", issuedCertificate.SerialNumber.String(), "reason", reason.String())
	httpWrapper.revokeAnswer(w, r, httpWrapper.oneCa.RevokeCertificate(r.Context(), requestPolicyInput(r), issuedCertificate, reason))
}

// revokeAnswer answers the outcome of a revocation: 202 once it is in the CRL.
func (httpWrapper *httpWrapperType) revokeAnswer(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		httpWrapper.failWith(w, r, "revoking a certificate", err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
