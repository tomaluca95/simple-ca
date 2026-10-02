package opa_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/tomaluca95/simple-ca/internal/opa"
)

func TestDecideObjectResult(t *testing.T) {
	server := newServer(t, http.StatusOK, `{"result": {"allow": true, "key_usage": ["digital_signature"], "ext_key_usage": ["server_auth", "client_auth"]}}`)
	decision, err := opa.Decide(context.Background(), server.URL, testTimeout, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(decision.KeyUsage, []string{"digital_signature"}) || !slices.Equal(decision.ExtKeyUsage, []string{"server_auth", "client_auth"}) {
		t.Errorf("unexpected decision %+v", decision)
	}
}

func TestDecideObjectDenied(t *testing.T) {
	server := newServer(t, http.StatusOK, `{"result": {"allow": false, "reasons": ["lifetime too long", "name outside the suffixes"]}}`)
	_, err := opa.Decide(context.Background(), server.URL, testTimeout, map[string]any{})
	var denied *opa.DeniedError
	if !errors.Is(err, opa.ErrNotAuthorized) || !errors.As(err, &denied) {
		t.Fatalf("expected a DeniedError, got %v", err)
	}
	if !slices.Equal(denied.Reasons, []string{"lifetime too long", "name outside the suffixes"}) {
		t.Errorf("unexpected reasons %q", denied.Reasons)
	}
	if err.Error() != "not authorized by the policy: lifetime too long; name outside the suffixes" {
		t.Errorf("unexpected message %q", err.Error())
	}
}

func TestDecideAllowWithoutUsages(t *testing.T) {
	server := newServer(t, http.StatusOK, `{"result": {"allow": true}}`)
	decision, err := opa.Decide(context.Background(), server.URL, testTimeout, map[string]any{})
	if err != nil || decision.KeyUsage != nil || decision.ExtKeyUsage != nil {
		t.Fatalf("got %+v, %v", decision, err)
	}
}

func TestDecideMalformedObjectIsUnavailable(t *testing.T) {
	for name, body := range map[string]string{
		"no allow":      `{"result": {"key_usage": []}}`,
		"allow string":  `{"result": {"allow": "yes"}}`,
		"unknown field": `{"result": {"allow": true, "keyusage": []}}`,
		"number":        `{"result": 1}`,
		"bare boolean":  `{"result": true}`,
		"usages string": `{"result": {"allow": true, "key_usage": "digital_signature"}}`,
		"allow reasons": `{"result": {"allow": true, "reasons": ["x"]}}`,
		"deny usages":   `{"result": {"allow": false, "key_usage": ["digital_signature"]}}`,
		"empty reason":  `{"result": {"allow": false, "reasons": [""]}}`,
		"reason number": `{"result": {"allow": false, "reasons": [1]}}`,
		"long reason":   `{"result": {"allow": false, "reasons": ["` + strings.Repeat("x", 513) + `"]}}`,
		"many reasons":  `{"result": {"allow": false, "reasons": [` + strings.Repeat(`"x",`, 32) + `"x"]}}`,
	} {
		server := newServer(t, http.StatusOK, body)
		if _, err := opa.Decide(context.Background(), server.URL, testTimeout, map[string]any{}); !errors.Is(err, opa.ErrUnavailable) {
			t.Errorf("%s: expected ErrUnavailable, got %v", name, err)
		}
	}
}
