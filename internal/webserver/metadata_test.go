package webserver_test

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func signBodyWithMetadata(csrPem []byte, metadataJson string) string {
	return `{"csr": ` + strconv.Quote(string(csrPem)) + `, "not_after": "` + signNotAfter + `", "metadata": ` + metadataJson + `}`
}

type certificateRecord struct {
	Serial           string            `json:"serial"`
	Certificate      string            `json:"certificate"`
	Metadata         map[string]string `json:"metadata"`
	NotBefore        string            `json:"not_before"`
	NotAfter         string            `json:"not_after"`
	Status           string            `json:"status"`
	RevokedAt        string            `json:"revoked_at"`
	RevocationReason string            `json:"revocation_reason"`
}

func readRecord(t *testing.T, rr interface{ Bytes() []byte }) certificateRecord {
	t.Helper()
	var record certificateRecord
	if err := json.Unmarshal(rr.Bytes(), &record); err != nil {
		t.Fatalf("record body %q: %v", rr.Bytes(), err)
	}
	return record
}

func TestSignMetadataReachesThePolicyAndIsServedBack(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{"/issuing/sign": `{"allow": true}`, "/issuing/read": `{"allow": true}`, "/issuing/revoke": `{"allow": true}`})
	h := newHierarchyHandler(t, recorder)

	rr := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBodyWithMetadata(makeCsrPem(t, []string{"www.example.com"}, nil), `{"ticket": "OPS-1", "owner.team": "web"}`), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("sign: %d %s", rr.Code, rr.Body.String())
	}
	leaf := parsePemCertificates(t, rr.Body.Bytes())[0]
	metadata, _ := recorder.lastInput(t, "/issuing/sign")["metadata"].(map[string]any)
	if metadata["ticket"] != "OPS-1" || metadata["owner.team"] != "web" || len(metadata) != 2 {
		t.Errorf("input.metadata = %v", metadata)
	}
	for _, extension := range leaf.Extensions {
		if strings.Contains(string(extension.Value), "OPS-1") {
			t.Fatalf("metadata leaked into extension %v", extension.Id)
		}
	}

	path := "/ca/issuing/certificates/" + leaf.SerialNumber.String()
	got := serve(t, h, http.MethodGet, path, "", map[string]string{"Authorization": "Bearer reader"})
	if got.Code != http.StatusOK {
		t.Fatalf("read: %d %s", got.Code, got.Body.String())
	}
	if got.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", got.Header().Get("Cache-Control"))
	}
	record := readRecord(t, got.Body)
	if record.Serial != leaf.SerialNumber.String() || record.Status != "valid" || record.Metadata["ticket"] != "OPS-1" || record.Metadata["owner.team"] != "web" {
		t.Errorf("record = %+v", record)
	}
	if served := parsePemCertificates(t, []byte(record.Certificate)); len(served) != 1 || !served[0].Equal(leaf) {
		t.Error("the record must carry the issued certificate")
	}
	input := recorder.lastInput(t, "/issuing/read")
	if input["authorization"] != "Bearer reader" {
		t.Errorf("read input.authorization = %v", input["authorization"])
	}
	if readMetadata, _ := input["metadata"].(map[string]any); readMetadata["ticket"] != "OPS-1" {
		t.Errorf("read input.metadata = %v", input["metadata"])
	}
	if certificate, _ := input["certificate"].(map[string]any); certificate == nil {
		t.Error("read input.certificate missing")
	}

	if code := serve(t, h, http.MethodPost, "/ca/issuing/revoke", `{"serial": "`+leaf.SerialNumber.String()+`", "reason": "key_compromise"}`, nil).Code; code != http.StatusAccepted {
		t.Fatalf("revoke: %d", code)
	}
	record = readRecord(t, serve(t, h, http.MethodGet, path, "", nil).Body)
	if record.Status != "revoked" || record.RevocationReason != "key_compromise" || record.RevokedAt == "" {
		t.Errorf("after revoke, record = %+v", record)
	}
}

func TestSignWithoutMetadataHasAnEmptyObject(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{"/issuing/sign": `{"allow": true}`, "/issuing/read": `{"allow": true}`})
	h := newHierarchyHandler(t, recorder)
	rr := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBody(makeCsrPem(t, []string{"www.example.com"}, nil)), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("sign: %d", rr.Code)
	}
	if metadata, ok := recorder.lastInput(t, "/issuing/sign")["metadata"].(map[string]any); !ok || len(metadata) != 0 {
		t.Errorf("input.metadata must be an empty object, got %#v", recorder.lastInput(t, "/issuing/sign")["metadata"])
	}
	leaf := parsePemCertificates(t, rr.Body.Bytes())[0]
	record := readRecord(t, serve(t, h, http.MethodGet, "/ca/issuing/certificates/"+leaf.SerialNumber.String(), "", nil).Body)
	if record.Metadata == nil || len(record.Metadata) != 0 {
		t.Errorf("metadata = %#v, want {}", record.Metadata)
	}
}

func TestSignRefusesInvalidMetadata(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{"/issuing/sign": `{"allow": true}`})
	h := newHierarchyHandler(t, recorder)
	csrPem := makeCsrPem(t, []string{"www.example.com"}, nil)
	// The cases themselves are caissuingprocess.Metadata's; these check the answer.
	for name, metadataJson := range map[string]string{
		"not an object":    `["a"]`,
		"a number value":   `{"a": 1}`,
		"a repeated key":   `{"a": "1", "a": "2"}`,
		"an uppercase key": `{"Ticket": "1"}`,
	} {
		t.Run(name, func(t *testing.T) {
			rr := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBodyWithMetadata(csrPem, metadataJson), nil)
			if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "invalid_metadata") {
				t.Errorf("%d %s, want 400 invalid_metadata", rr.Code, rr.Body.String())
			}
		})
	}
	recorder.mu.Lock()
	asked := len(recorder.inputs["/issuing/sign"])
	recorder.mu.Unlock()
	if asked != 0 {
		t.Errorf("invalid metadata must be refused before the policy, which was asked %d times", asked)
	}
	for _, accepted := range []string{`null`, `{}`, `{"a-b_c.d9": ""}`} {
		if rr := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBodyWithMetadata(makeCsrPem(t, []string{"www.example.com"}, nil), accepted), nil); rr.Code != http.StatusOK {
			t.Errorf("metadata %s: %d %s", accepted, rr.Code, rr.Body.String())
		}
	}
}

func TestIdempotentReplayMustCarryTheSameMetadata(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{"/issuing/sign": `{"allow": true}`})
	h := newHierarchyHandler(t, recorder)
	csrPem := makeCsrPem(t, []string{"www.example.com"}, nil)
	key := map[string]string{"Idempotency-Key": "order-7"}

	first := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBodyWithMetadata(csrPem, `{"a": "1", "b": "2"}`), key)
	reordered := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBodyWithMetadata(csrPem, `{"b": "2", "a": "1"}`), key)
	if first.Code != http.StatusOK || reordered.Code != http.StatusOK || first.Body.String() != reordered.Body.String() {
		t.Fatalf("the same metadata in another order is the same request: %d %d", first.Code, reordered.Code)
	}
	for name, metadataJson := range map[string]string{
		"another value": `{"a": "1", "b": "3"}`,
		"a missing key": `{"a": "1"}`,
		"none":          `null`,
	} {
		if rr := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBodyWithMetadata(csrPem, metadataJson), key); rr.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s, want 422", name, rr.Code, rr.Body.String())
		}
	}
}

func TestCertificateRecordRefusals(t *testing.T) {
	recorder := newRecordingOpa(t, map[string]string{"/issuing/sign": `{"allow": true}`})
	h := newHierarchyHandler(t, recorder)
	rr := serve(t, h, http.MethodPost, "/ca/issuing/sign", signBody(makeCsrPem(t, []string{"www.example.com"}, nil)), nil)
	serial := parsePemCertificates(t, rr.Body.Bytes())[0].SerialNumber.String()

	for name, test := range map[string]struct {
		path string
		code int
	}{
		"denied by the read policy": {"/ca/issuing/certificates/" + serial, http.StatusForbidden},
		"an unknown serial":         {"/ca/issuing/certificates/12345", http.StatusNotFound},
		"not a number":              {"/ca/issuing/certificates/abc", http.StatusBadRequest},
		"a leading zero":            {"/ca/issuing/certificates/0" + serial, http.StatusBadRequest},
		"zero":                      {"/ca/issuing/certificates/0", http.StatusBadRequest},
		"negative":                  {"/ca/issuing/certificates/-" + serial, http.StatusBadRequest},
		"too long":                  {"/ca/issuing/certificates/" + strings.Repeat("9", 41), http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			got := serve(t, h, http.MethodGet, test.path, "", nil)
			if got.Code != test.code {
				t.Errorf("%d %s, want %d", got.Code, got.Body.String(), test.code)
			}
			if strings.Contains(got.Body.String(), "BEGIN CERTIFICATE") {
				t.Error("a refusal must not carry the certificate")
			}
		})
	}
}
