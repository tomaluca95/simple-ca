package webserver_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tomaluca95/simple-ca/internal/types"
	"github.com/tomaluca95/simple-ca/internal/webserver"
)

// recordingOpa answers every policy path with the configured result and
// keeps the inputs it was asked about.
type recordingOpa struct {
	mu      sync.Mutex
	results map[string]string
	inputs  map[string][]map[string]any
	server  *httptest.Server
}

func newRecordingOpa(t *testing.T, results map[string]string) *recordingOpa {
	t.Helper()
	recorder := &recordingOpa{results: results, inputs: map[string][]map[string]any{}}
	recorder.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Input map[string]any `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("OPA body: %v", err)
		}
		// One policy per CA: the action picks the recorded path.
		path := r.URL.Path + "/" + body.Input["action"].(string)
		recorder.mu.Lock()
		recorder.inputs[path] = append(recorder.inputs[path], body.Input)
		result, ok := recorder.results[path]
		recorder.mu.Unlock()
		if !ok {
			result = `{"allow": false}`
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"result": ` + result + `}`))
	}))
	t.Cleanup(recorder.server.Close)
	return recorder
}

func (recorder *recordingOpa) url(path string) *types.PolicyType {
	return &types.PolicyType{Url: recorder.server.URL + path, Timeout: time.Second}
}

func (recorder *recordingOpa) lastInput(t *testing.T, path string) map[string]any {
	t.Helper()
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	inputs := recorder.inputs[path]
	if len(inputs) == 0 {
		t.Fatalf("OPA was never asked at %s", path)
	}
	return inputs[len(inputs)-1]
}

func newHierarchyHandler(t *testing.T, recorder *recordingOpa) http.Handler {
	t.Helper()
	configFile := types.ConfigFileType{
		DataDirectory: t.TempDir(),
		CertificateAuthorities: map[string]types.CertificateAuthorityType{
			"root": {
				Subject:   types.CertificateAuthoritySubjectType{CommonName: "Web Root"},
				KeyConfig: types.KeyConfigType{Type: "ecdsa", Curve: "P-384"},
				CrlTtl:    12 * time.Hour,
				Validity:  testCaValidity,
				Policy:    recorder.url("/root"),
			},
			"issuing": {
				Parent:    "root",
				Subject:   types.CertificateAuthoritySubjectType{CommonName: "Web Issuing"},
				KeyConfig: types.KeyConfigType{Type: "ecdsa", Curve: "P-256"},
				CrlTtl:    12 * time.Hour,
				Validity:  testCaValidity,
				Policy:    recorder.url("/issuing"),
			},
		},
	}
	h, err := webserver.CreateHandler(newServerContext(t), slog.Default(), configFile)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func serve(t *testing.T, h http.Handler, method string, path string, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

// signNotAfter is one fixed expiry so that idempotent replays send the same body.
var signNotAfter = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

func signBody(csrPem []byte) string {
	return `{"csr": ` + strconv.Quote(string(csrPem)) + `, "not_after": "` + signNotAfter + `"}`
}

func parsePemCertificates(t *testing.T, pemBytes []byte) []*x509.Certificate {
	t.Helper()
	certificates := []*x509.Certificate{}
	for {
		var block *pem.Block
		block, pemBytes = pem.Decode(pemBytes)
		if block == nil {
			return certificates
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certificates = append(certificates, certificate)
	}
}

func TestHierarchyRoutesServeTheChain(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{"/issuing/sign": `{"allow": true, "ext_key_usage": ["client_auth"]}`})
	h := newHierarchyHandler(t, recorder)

	rootPem := serve(t, h, http.MethodGet, "/ca/root/ca.pem", "", nil).Body.Bytes()
	if got := serve(t, h, http.MethodGet, "/ca/issuing/root.pem", "", nil).Body.Bytes(); !bytes.Equal(got, rootPem) {
		t.Error("an intermediate must serve its root at root.pem")
	}
	issuingPem := serve(t, h, http.MethodGet, "/ca/issuing/ca.pem", "", nil).Body.Bytes()
	if got := serve(t, h, http.MethodGet, "/ca/issuing/chain.pem", "", nil).Body.Bytes(); !bytes.Equal(got, issuingPem) {
		t.Error("chain.pem of an intermediate below the root must be the intermediate alone")
	}
	if rr := serve(t, h, http.MethodGet, "/ca/root/chain.pem", "", nil); rr.Code != http.StatusOK || rr.Body.Len() != 0 {
		t.Errorf("the root's chain.pem must be empty, got %d %q", rr.Code, rr.Body.String())
	}

	rr := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBody(makeCsrPem(t, []string{"www.example.com"}, nil)), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("sign: %d %s", rr.Code, rr.Body.String())
	}
	bundle := parsePemCertificates(t, rr.Body.Bytes())
	if len(bundle) != 2 || !bytes.Equal(bundle[1].Raw, parsePemCertificates(t, issuingPem)[0].Raw) {
		t.Fatalf("sign must answer with the leaf and the chain without the root, got %d certificates", len(bundle))
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(rootPem)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(bundle[1])
	if _, err := bundle[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("the leaf must chain to the root for clientAuth: %v", err)
	}
	if len(bundle[0].ExtKeyUsage) != 1 || bundle[0].ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("the leaf must carry exactly the policy's ext_key_usage, got %v", bundle[0].ExtKeyUsage)
	}
	ca, _ := recorder.lastInput(t, "/issuing/sign")["ca"].(map[string]any)
	if ca["id"] != "issuing" || ca["parent"] != "root" {
		t.Errorf("input.ca = %v", ca)
	}

	if rr := serve(t, h, http.MethodPost, "/ca/root/sign", signBody(makeCsrPem(t, []string{"www.example.com"}, nil)), nil); rr.Code != http.StatusForbidden {
		t.Errorf("a root whose policy refuses leaves must answer 403, got %d", rr.Code)
	}
	for _, old := range []string{"/ca/issuing/issuer.pem", "/ca/issuing/crt/crl.pem"} {
		if rr := serve(t, h, http.MethodGet, old, "", nil); rr.Code != http.StatusNotFound {
			t.Errorf("%s must be gone, got %d", old, rr.Code)
		}
	}
}

func TestHierarchyIdempotencyKey(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{"/issuing/sign": `{"allow": true}`})
	h := newHierarchyHandler(t, recorder)
	csrPem := makeCsrPem(t, []string{"www.example.com"}, nil)

	first := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBody(csrPem), map[string]string{"Idempotency-Key": "order-42"})
	second := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBody(csrPem), map[string]string{"Idempotency-Key": "order-42"})
	if first.Code != http.StatusOK || second.Code != http.StatusOK || !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Fatalf("a retry with the same key must answer with the same bundle: %d %d", first.Code, second.Code)
	}
	other := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBody(makeCsrPem(t, []string{"www.example.com"}, nil)), map[string]string{"Idempotency-Key": "order-42"})
	if other.Code != http.StatusUnprocessableEntity {
		t.Errorf("the same key with another CSR must answer 422, got %d", other.Code)
	}
	for _, key := range []string{"", strings.Repeat("k", 256)} {
		if invalid := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBody(csrPem), map[string]string{"Idempotency-Key": key}); invalid.Code != http.StatusBadRequest {
			t.Errorf("key %q must answer 400, got %d", key, invalid.Code)
		}
	}
}

func TestHierarchyRevocationReasons(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{"/issuing/sign": `{"allow": true}`, "/issuing/revoke": `{"allow": true}`, "/root/revoke": `{"allow": true}`})
	h := newHierarchyHandler(t, recorder)

	leaf := parsePemCertificates(t, serve(t, h, http.MethodPost, "/ca/issuing/sign", signBody(makeCsrPem(t, []string{"www.example.com"}, nil)), nil).Body.Bytes())[0]
	rr := serve(t, h, http.MethodPost, "/ca/issuing/revoke", `{"serial": "`+leaf.SerialNumber.String()+`", "reason": "key_compromise"}`, nil)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("revoke: %d %s", rr.Code, rr.Body.String())
	}
	if reason := recorder.lastInput(t, "/issuing/revoke")["reason"]; reason != "key_compromise" {
		t.Errorf("input.reason = %v", reason)
	}
	assertCrlReason(t, serve(t, h, http.MethodGet, "/ca/issuing/crl.pem", "", nil).Body.Bytes(), leaf.SerialNumber, 1)

	// The intermediate is revoked through its parent, and stops signing.
	issuingPem := serve(t, h, http.MethodGet, "/ca/issuing/ca.pem", "", nil).Body.String()
	rr = serve(t, h, http.MethodPost, "/ca/root/revoke", `{"certificate": `+strconv.Quote(issuingPem)+`, "reason": "ca_compromise"}`, nil)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("revoke the intermediate: %d %s", rr.Code, rr.Body.String())
	}
	assertCrlReason(t, serve(t, h, http.MethodGet, "/ca/root/crl.pem", "", nil).Body.Bytes(), parsePemCertificates(t, []byte(issuingPem))[0].SerialNumber, 2)
	if rr := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBody(makeCsrPem(t, []string{"www.example.com"}, nil)), nil); rr.Code != http.StatusConflict {
		t.Errorf("a revoked intermediate must answer 409, got %d", rr.Code)
	}
}

func assertCrlReason(t *testing.T, crlPem []byte, serial *big.Int, reasonCode int) {
	t.Helper()
	block, _ := pem.Decode(crlPem)
	if block == nil {
		t.Fatal("no CRL")
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(serial) == 0 {
			if entry.ReasonCode != reasonCode {
				t.Errorf("serial %s: reason %d, want %d", serial, entry.ReasonCode, reasonCode)
			}
			return
		}
	}
	t.Errorf("serial %s is not in the CRL", serial)
}

// testTlsFiles writes a CA, a server certificate it signed and a client
// certificate it signed, and returns their file names and the client pair.
func testTlsFiles(t *testing.T) (serverCert string, serverKey string, clientCa string, client tls.Certificate) {
	t.Helper()
	directory := t.TempDir()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	caKey := newKey()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test client CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCertificate, _ := x509.ParseCertificate(caDer)
	issue := func(serial int64, template *x509.Certificate) ([]byte, []byte) {
		key := newKey()
		template.SerialNumber = big.NewInt(serial)
		template.NotBefore, template.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, template, caCertificate, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDer, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDer})
	}
	serverCertPem, serverKeyPem := issue(2, &x509.Certificate{Subject: pkix.Name{CommonName: "127.0.0.1"}, DNSNames: []string{"localhost"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	clientCertPem, clientKeyPem := issue(3, &x509.Certificate{Subject: pkix.Name{CommonName: "acme-server"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})

	serverCert, serverKey, clientCa = filepath.Join(directory, "server.crt"), filepath.Join(directory, "server.key"), filepath.Join(directory, "clients.pem")
	for name, content := range map[string][]byte{
		serverCert: serverCertPem,
		serverKey:  serverKeyPem,
		clientCa:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDer}),
	} {
		if err := os.WriteFile(name, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	client, err = tls.X509KeyPair(clientCertPem, clientKeyPem)
	if err != nil {
		t.Fatal(err)
	}
	return serverCert, serverKey, clientCa, client
}

func TestTlsClientCertificateReachesThePolicy(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{"/issuing/sign": `{"allow": true}`})
	h := newHierarchyHandler(t, recorder)
	serverCert, serverKey, clientCa, client := testTlsFiles(t)

	for _, clientAuth := range []string{types.ClientAuthRequest, types.ClientAuthRequire} {
		tlsConfig, err := webserver.TlsConfig(types.HttpServerTlsType{CertificateFile: serverCert, PrivateKeyFile: serverKey, ClientCaFile: clientCa, ClientAuth: clientAuth})
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewUnstartedServer(h)
		server.TLS = tlsConfig
		server.StartTLS()
		t.Cleanup(server.Close)

		withClientCertificate := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{client}}}}
		resp, err := withClientCertificate.Post(server.URL+"/ca/issuing/sign", "application/json", strings.NewReader(signBody(makeCsrPem(t, []string{"www.example.com"}, nil))))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: sign over TLS: %d", clientAuth, resp.StatusCode)
		}
		clientCertificate, _ := recorder.lastInput(t, "/issuing/sign")["client_certificate"].(map[string]any)
		if subject, _ := clientCertificate["subject"].(map[string]any); subject["dn"] != "CN=acme-server" {
			t.Errorf("%s: input.client_certificate = %v", clientAuth, clientCertificate)
		}

		anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		resp, err = anonymous.Get(server.URL + "/ca/issuing/ca.pem")
		switch clientAuth {
		case types.ClientAuthRequest:
			if err != nil {
				t.Fatalf("request: a client without a certificate must be served: %v", err)
			}
			resp.Body.Close()
		case types.ClientAuthRequire:
			if err == nil {
				resp.Body.Close()
				t.Errorf("require: a client without a certificate must be refused")
			}
		}
	}
}

func TestTlsConfigErrors(t *testing.T) {
	serverCert, serverKey, _, _ := testTlsFiles(t)
	if _, err := webserver.TlsConfig(types.HttpServerTlsType{CertificateFile: serverCert, PrivateKeyFile: serverCert}); err == nil {
		t.Error("a certificate used as its own key must be refused")
	}
	if _, err := webserver.TlsConfig(types.HttpServerTlsType{CertificateFile: serverCert, PrivateKeyFile: serverKey, ClientCaFile: serverKey}); err == nil {
		t.Error("a client CA file holding no certificate must be refused")
	}
	tlsConfig, err := webserver.TlsConfig(types.HttpServerTlsType{CertificateFile: serverCert, PrivateKeyFile: serverKey, ClientAuth: types.ClientAuthNone})
	if err != nil || tlsConfig.ClientAuth != tls.NoClientCert || tlsConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("server-only TLS: %+v %v", tlsConfig, err)
	}
}
