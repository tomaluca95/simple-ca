// Package opaclient is the transport to an OPA decision URL: it POSTs {"input": ...} and returns
// the decision's result, refusing a non-200 answer, an oversized body and an undefined decision.
// What the result means is left to the caller's policy contract.
package opaclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// MaxResponseBytes caps a response: a misconfigured or compromised endpoint must not force
// unbounded memory use.
const MaxResponseBytes = 1 << 20

// NewHTTPClient returns the client to use for Query. Redirects are refused and environment proxies
// ignored: the verdict must come from the configured origin, and the input may carry credentials.
// A zero timeout leaves the budget to the request context.
func NewHTTPClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(request *http.Request, _ []*http.Request) error {
			return fmt.Errorf("refusing OPA redirect to %s", request.URL.Redacted())
		},
	}
}

// Query asks the decision at url about input and returns its raw result.
func Query(ctx context.Context, client *http.Client, url string, input any) (json.RawMessage, error) {
	body, err := json.Marshal(map[string]any{"input": input})
	if err != nil {
		return nil, fmt.Errorf("marshal OPA input: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build OPA request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("request OPA: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OPA returned unexpected status %s", response.Status)
	}
	answer, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read OPA response: %w", err)
	}
	if len(answer) > MaxResponseBytes {
		return nil, fmt.Errorf("OPA response exceeds %d bytes", MaxResponseBytes)
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(answer, &envelope); err != nil {
		return nil, fmt.Errorf("decode OPA response: %w", err)
	}
	// OPA answers an undefined decision with no result: a URL naming no rule, or a policy not
	// loaded yet. That is a configuration fault, never a verdict.
	if len(envelope.Result) == 0 || string(envelope.Result) == "null" {
		return nil, errors.New("OPA returned no result: the decision is undefined at the configured URL")
	}
	return envelope.Result, nil
}
