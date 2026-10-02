package mainprocess_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tomaluca95/simple-ca/internal/caissuingprocess"
	"github.com/tomaluca95/simple-ca/internal/mainprocess"
	"github.com/tomaluca95/simple-ca/internal/types"
)

func newMockOpa(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"result": {"allow": true}}`))
	}))
	t.Cleanup(server.Close)
	return server
}

// cliConfig is one RSA CA under dataDirectory asking the policy at opaUrl; an empty opaUrl names no policy.
func cliConfig(dataDirectory, caId, opaUrl string) types.ConfigFileType {
	caConfig := types.CertificateAuthorityType{
		Subject:   types.CertificateAuthoritySubjectType{CommonName: "test_ca_1"},
		KeyConfig: types.KeyConfigType{Type: "rsa", Size: 2048},
		CrlTtl:    12 * time.Hour,
		Validity:  testCaValidity,
	}
	if opaUrl != "" {
		caConfig.Policy = &types.PolicyType{Url: opaUrl, Timeout: time.Second}
	}
	return types.ConfigFileType{DataDirectory: dataDirectory, CertificateAuthorities: map[string]types.CertificateAuthorityType{caId: caConfig}}
}

func TestRun(t *testing.T) {
	opaUrl := newMockOpa(t).URL
	fileAsDataDirectory := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(fileAsDataDirectory, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	lockedDataDirectory := t.TempDir()
	unlock, err := caissuingprocess.LockDataDirectory(lockedDataDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	for _, c := range []struct {
		name   string
		config types.ConfigFileType
		// want is nil for a run that succeeds, errAny for one that fails with any error.
		want error
	}{
		{"standard run", cliConfig(t.TempDir(), "ca_id_1", opaUrl), nil},
		{"data directory is a file", cliConfig(fileAsDataDirectory, "ca_id_1", opaUrl), errAny},
		{"data directory locked", cliConfig(lockedDataDirectory, "ca_id_1", "http://127.0.0.1:1/never-asked"), caissuingprocess.ErrDataDirectoryLocked},
		{"invalid CA id", cliConfig(t.TempDir(), "ca.invalid", opaUrl), errAny},
		{"no policy", cliConfig(t.TempDir(), "ca_id_1", ""), types.ErrInvalidConfig},
	} {
		err := mainprocess.RunWithConfigFileData(context.Background(), slog.Default(), c.config)
		if (err == nil) != (c.want == nil) || (c.want != nil && c.want != errAny && !errors.Is(err, c.want)) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.want)
		}
	}
}

var errAny = errors.New("any error")

func TestOpaDeniedFailsRun(t *testing.T) {
	logger := slog.Default()
	dataDirectory := t.TempDir()
	caId := "ca_id_1"

	opaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"result": {"allow": false}}`))
	}))
	defer opaServer.Close()
	opaUrl := opaServer.URL

	csrDir := filepath.Join(dataDirectory, caId, "data", "csr")
	if err := os.MkdirAll(csrDir, 0o755); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "www.example.com"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	if err := os.WriteFile(filepath.Join(csrDir, "test.csr.pem"), csrPem, 0o644); err != nil {
		t.Fatal(err)
	}

	configObject := cliConfig(dataDirectory, caId, opaUrl)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configObject); err == nil {
		t.Error("expected run to fail when OPA denies")
	}

	crtDir := filepath.Join(dataDirectory, caId, "data", "crt")
	entries, err := os.ReadDir(crtDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("denied request must not write a certificate, crt dir: %v", entries)
	}
	if _, err := os.Stat(filepath.Join(csrDir, "test.csr.pem")); !os.IsNotExist(err) {
		t.Fatalf("denied request must leave the spool: %v", err)
	}
	if _, err := os.Stat(filepath.Join(csrDir, "signature-failed", "test.csr.pem")); err != nil {
		t.Fatalf("denied request must move to the signature-failed directory: %v", err)
	}
}

func TestCliOpaInputContract(t *testing.T) {
	logger := slog.Default()
	dataDirectory := t.TempDir()
	caId := "ca_id_1"

	type receivedOpaInput struct {
		Input struct {
			Runtime       string `json:"runtime"`
			Authorization string `json:"authorization"`
			Action        string `json:"action"`
			Kind          string `json:"kind"`
		} `json:"input"`
	}
	type receivedOpaCall struct {
		path  string
		input receivedOpaInput
		raw   string
	}
	received := []receivedOpaCall{}
	opaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("cannot read OPA body: %v", err)
		}
		var input receivedOpaInput
		if err := json.Unmarshal(raw, &input); err != nil {
			t.Errorf("cannot decode OPA input %q: %v", raw, err)
		}
		received = append(received, receivedOpaCall{path: input.Input.Action + "/" + input.Input.Kind, input: input, raw: string(raw)})
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"result": {"allow": true}}`))
	}))
	defer opaServer.Close()

	csrDir := filepath.Join(dataDirectory, caId, "data", "csr")
	if err := os.MkdirAll(csrDir, 0o755); err != nil {
		t.Fatal(err)
	}
	leafCsrPem := newCliCsrPem(t, pkix.Name{CommonName: "www.example.com"}, nil)
	if err := os.WriteFile(filepath.Join(csrDir, "leaf.csr.pem"), leafCsrPem, 0o644); err != nil {
		t.Fatal(err)
	}
	caTrueCsrPem := newCliCsrPem(t, pkix.Name{CommonName: "sub-ca.example.com"}, caTruePkixExtensions())
	if err := os.WriteFile(filepath.Join(csrDir, "ca.csr.pem"), caTrueCsrPem, 0o644); err != nil {
		t.Fatal(err)
	}

	configObject := cliConfig(dataDirectory, caId, opaServer.URL)

	if err := mainprocess.RunWithConfigFileData(context.Background(), logger, configObject); err != nil {
		t.Error(err)
		return
	}

	if len(received) != 2 {
		t.Fatalf("expected one OPA call per CSR, got %d", len(received))
	}
	countByPath := map[string]int{}
	byPath := map[string]receivedOpaCall{}
	for _, one := range received {
		countByPath[one.path]++
		byPath[one.path] = one
	}
	for _, path := range []string{"sign/leaf", "sign/ca"} {
		if countByPath[path] != 1 {
			t.Errorf("%s: want 1 OPA call, got %d", path, countByPath[path])
		}
		one, ok := byPath[path]
		if !ok {
			t.Errorf("no OPA call to %s, received %v", path, received)
			continue
		}
		if one.input.Input.Runtime != "cli" {
			t.Errorf("%s: input.runtime = %q, want cli", path, one.input.Input.Runtime)
		}
		if one.input.Input.Authorization != "" {
			t.Errorf("%s: input.authorization = %q, want empty", path, one.input.Input.Authorization)
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(one.raw), &body); err != nil {
			t.Fatal(err)
		}
		input, ok := body["input"].(map[string]any)
		if !ok {
			t.Errorf("%s: OPA body %q is not an {\"input\": ...} envelope", path, one.raw)
			continue
		}
		if ca, _ := input["ca"].(map[string]any); ca["id"] != caId || ca["parent"] != "" {
			t.Errorf("%s: input.ca = %v, want the id %q and no parent", path, input["ca"], caId)
		}
		if _, hasRemoteAddr := input["remote_addr"]; hasRemoteAddr {
			t.Errorf("%s: CLI input must not carry remote_addr, got %q", path, one.raw)
		}
	}
}

func newCliCsrPem(t *testing.T, subject pkix.Name, extraExtensions []pkix.Extension) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         subject,
		ExtraExtensions: extraExtensions,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
}

func caTruePkixExtensions() []pkix.Extension {
	return []pkix.Extension{
		{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}},
	}
}
