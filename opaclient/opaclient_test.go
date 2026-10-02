package opaclient_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tomaluca95/simple-ca/opaclient"
)

func TestQuery(t *testing.T) {
	for _, c := range []struct {
		name    string
		handler http.HandlerFunc
		want    string
		wantErr string
	}{
		{"result", func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || string(body) != `{"input":{"a":1}}` {
				t.Errorf("request %s %q %s", r.Method, r.Header.Get("Content-Type"), body)
			}
			_, _ = w.Write([]byte(`{"result":{"allow":true}}`))
		}, `{"allow":true}`, ""},
		{"undefined", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }, "", "undefined"},
		{"null", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"result":null}`)) }, "", "undefined"},
		{"status", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, "", "unexpected status"},
		{"oversized", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"result":"` + strings.Repeat("x", opaclient.MaxResponseBytes) + `"}`))
		}, "", "exceeds"},
		{"not JSON", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`<html>`)) }, "", "decode OPA response"},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}, "", "refusing OPA redirect"},
	} {
		server := httptest.NewServer(c.handler)
		result, err := opaclient.Query(context.Background(), opaclient.NewHTTPClient(0), server.URL, map[string]any{"a": 1})
		server.Close()
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: err %v, want %q", c.name, err, c.wantErr)
			}
			continue
		}
		if err != nil || string(result) != c.want {
			t.Errorf("%s: %s, %v", c.name, result, err)
		}
	}
	if _, err := opaclient.Query(context.Background(), opaclient.NewHTTPClient(0), "http://127.0.0.1:1", json.RawMessage(`{}`)); err == nil {
		t.Error("an unreachable OPA answered")
	}
}
