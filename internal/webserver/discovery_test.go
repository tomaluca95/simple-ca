package webserver_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tomaluca95/simple-ca/internal/types"
	"github.com/tomaluca95/simple-ca/internal/webserver"
)

type discoveryDocument struct {
	CertificateAuthorities []struct {
		ID         string  `json:"id"`
		Parent     *string `json:"parent"`
		Status     string  `json:"status"`
		CommonName string  `json:"common_name"`
		KeyType    string  `json:"key_type"`
		NotBefore  string  `json:"not_before"`
		NotAfter   string  `json:"not_after"`
		Links      struct {
			CaPem    string `json:"ca_pem"`
			ChainPem string `json:"chain_pem"`
			RootPem  string `json:"root_pem"`
			CrlPem   string `json:"crl_pem"`
		} `json:"links"`
	} `json:"certificate_authorities"`
}

func newDiscoveryHandler(t *testing.T, recorder *recordingOpa, baseContextPath string) http.Handler {
	t.Helper()
	futureNotBefore := time.Now().Add(24 * time.Hour).UTC()
	configFile := types.ConfigFileType{
		DataDirectory: t.TempDir(),
		HttpServer: &types.HttpServerType{
			ListenAddress:   "127.0.0.1",
			ListenPort:      5000,
			Timeout:         5 * time.Second,
			BaseContextPath: baseContextPath,
			DiscoveryPolicy: recorder.url("/discovery"),
		},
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
				KeyConfig: types.KeyConfigType{Type: "rsa", Size: 2048},
				CrlTtl:    12 * time.Hour,
				Validity:  testCaValidity,
				Policy:    recorder.url("/issuing"),
			},
			"future": {
				Parent:    "root",
				Subject:   types.CertificateAuthoritySubjectType{CommonName: "Web Future"},
				KeyConfig: types.KeyConfigType{Type: "ecdsa", Curve: "P-256"},
				CrlTtl:    12 * time.Hour,
				Validity: types.CertificateAuthorityValidityType{
					NotBefore: futureNotBefore,
					NotAfter:  time.Date(2098, time.January, 1, 0, 0, 0, 0, time.UTC),
				},
				Policy: recorder.url("/future"),
			},
		},
	}
	h, err := webserver.CreateHandler(newServerContext(t), slog.Default(), configFile)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func decodeDiscovery(t *testing.T, body []byte) discoveryDocument {
	t.Helper()
	var document discoveryDocument
	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatalf("discovery body %q: %v", body, err)
	}
	return document
}

func TestDiscoveryListsOnlyActiveCAs(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{"/discovery/list": `{"allow": true}`})
	h := newDiscoveryHandler(t, recorder, "")

	rr := serve(t, h, http.MethodGet, "/ca/index.json", "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("discovery: %d %s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	document := decodeDiscovery(t, rr.Body.Bytes())
	if len(document.CertificateAuthorities) != 2 {
		t.Fatalf("expected issuing and root only, got %+v", document.CertificateAuthorities)
	}
	issuing, root := document.CertificateAuthorities[0], document.CertificateAuthorities[1]
	if issuing.ID != "issuing" || issuing.Parent == nil || *issuing.Parent != "root" {
		t.Errorf("issuing entry = %+v", issuing)
	}
	if issuing.Status != "active" || issuing.CommonName != "Web Issuing" || issuing.KeyType != "rsa" {
		t.Errorf("issuing entry = %+v", issuing)
	}
	if issuing.Links.CaPem != "issuing/ca.pem" || issuing.Links.ChainPem != "issuing/chain.pem" ||
		issuing.Links.RootPem != "issuing/root.pem" || issuing.Links.CrlPem != "issuing/crl.pem" {
		t.Errorf("issuing links = %+v", issuing.Links)
	}
	if root.ID != "root" || root.Parent != nil || root.KeyType != "ecdsa" {
		t.Errorf("root entry = %+v", root)
	}
	if input := recorder.lastInput(t, "/discovery/list"); input["action"] != "list" {
		t.Errorf("input.action = %v", input["action"])
	}
	if rr := serve(t, h, http.MethodPost, "/ca/index.json", "", nil); rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST discovery = %d, want 405", rr.Code)
	}
}

func TestDiscoveryHidesRevokedIntermediate(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{
		"/discovery/list": `{"allow": true}`,
		"/root/revoke":    `{"allow": true}`,
	})
	h := newDiscoveryHandler(t, recorder, "")

	issuingPem := serve(t, h, http.MethodGet, "/ca/issuing/ca.pem", "", nil).Body.String()
	revoked := serve(t, h, http.MethodPost, "/ca/root/revoke", `{"certificate": `+strconvQuote(issuingPem)+`, "reason": "ca_compromise"}`, nil)
	if revoked.Code != http.StatusAccepted {
		t.Fatalf("revoke: %d %s", revoked.Code, revoked.Body.String())
	}
	rr := serve(t, h, http.MethodGet, "/ca/index.json", "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("discovery: %d %s", rr.Code, rr.Body.String())
	}
	document := decodeDiscovery(t, rr.Body.Bytes())
	if len(document.CertificateAuthorities) != 1 || document.CertificateAuthorities[0].ID != "root" {
		t.Errorf("revoked intermediate must be absent, got %+v", document.CertificateAuthorities)
	}
}

func TestDiscoveryIsAuthorizedByPolicy(t *testing.T) {
	denied := newRecordingOpa(t, map[string]string{})
	h := newDiscoveryHandler(t, denied, "")
	rr := serve(t, h, http.MethodGet, "/ca/index.json", "", nil)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("denied discovery = %d %s, want 403", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "issuing") || strings.Contains(rr.Body.String(), "root") {
		t.Error("a denied discovery must not list CAs")
	}

	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(unavailable.Close)
	configFile := types.ConfigFileType{
		DataDirectory: t.TempDir(),
		HttpServer: &types.HttpServerType{
			ListenAddress:   "127.0.0.1",
			ListenPort:      5000,
			Timeout:         5 * time.Second,
			DiscoveryPolicy: &types.PolicyType{Url: unavailable.URL, Timeout: time.Second},
		},
		CertificateAuthorities: map[string]types.CertificateAuthorityType{
			"root": {
				Subject:   types.CertificateAuthoritySubjectType{CommonName: "Web Root"},
				KeyConfig: types.KeyConfigType{Type: "ecdsa", Curve: "P-384"},
				CrlTtl:    12 * time.Hour,
				Validity:  testCaValidity,
				Policy:    denied.url("/root"),
			},
		},
	}
	h, err := webserver.CreateHandler(newServerContext(t), slog.Default(), configFile)
	if err != nil {
		t.Fatal(err)
	}
	if rr := serve(t, h, http.MethodGet, "/ca/index.json", "", nil); rr.Code != http.StatusServiceUnavailable {
		t.Errorf("unavailable policy discovery = %d %s, want 503", rr.Code, rr.Body.String())
	}
}

func TestDiscoveryFollowsBaseContextPath(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{"/discovery/list": `{"allow": true}`})
	h := newDiscoveryHandler(t, recorder, "/pki")
	if rr := serve(t, h, http.MethodGet, "/pki/ca/index.json", "", nil); rr.Code != http.StatusOK {
		t.Fatalf("prefixed discovery = %d %s", rr.Code, rr.Body.String())
	}
	if rr := serve(t, h, http.MethodGet, "/ca/index.json", "", nil); rr.Code != http.StatusNotFound {
		t.Errorf("bare discovery = %d, want 404 under the prefix", rr.Code)
	}
}

func TestDiscoveryAbsentWithoutPolicy(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{})
	h := newHierarchyHandler(t, recorder)
	if rr := serve(t, h, http.MethodGet, "/ca/index.json", "", nil); rr.Code != http.StatusNotFound {
		t.Errorf("discovery without a policy = %d, want 404", rr.Code)
	}
}

func strconvQuote(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}
