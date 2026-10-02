package caissuingprocess

import (
	"context"
	"crypto/x509"
	"fmt"
	"maps"
	"time"

	"github.com/tomaluca95/simple-ca/internal/opa"
	"github.com/tomaluca95/simple-ca/internal/types"
	"github.com/tomaluca95/simple-ca/x509view"
)

// The actions this CA asks its policy about, as input.action.
const (
	ActionSign   = "sign"
	ActionRevoke = "revoke"
	ActionRead   = "read"
)

// policyInput returns the fields every decision of this CA receives, merged
// with the caller's base input (runtime, remote address, authorization
// header...). This CA's policy is the only thing that authorizes a sign, a
// revocation or a read.
func (oneCa *OneCaType) policyInput(base map[string]any, action string) map[string]any {
	input := maps.Clone(base)
	if input == nil {
		input = map[string]any{}
	}
	input["action"] = action
	input["ca"] = map[string]any{"id": oneCa.caId, "parent": oneCa.caConfig.Parent}
	return input
}

// askSign asks this CA's policy whether csr may be signed as kind until
// notAfter. The input is base plus "action" ("sign"), "ca", "kind" ("leaf" or
// "ca"), "csr" (the full x509view of the CSR), "not_after",
// "lifetime_seconds" and "metadata" (an empty object when there is none). Only
// a leaf decision may carry key_usage and ext_key_usage.
func (oneCa *OneCaType) askSign(ctx context.Context, base map[string]any, csr *x509.CertificateRequest, kind string, notAfter time.Time, metadata Metadata) (signDecision, error) {
	input := oneCa.policyInput(base, ActionSign)
	input["kind"] = kind
	input["csr"] = x509view.FromCSR(csr)
	input["not_after"] = notAfter.UTC().Format(time.RFC3339)
	input["lifetime_seconds"] = int64(time.Until(notAfter).Seconds())
	input["metadata"] = metadata.policyValue()
	decision, err := opa.Decide(ctx, oneCa.caConfig.Policy.Url, oneCa.caConfig.Policy.Timeout, input)
	if err != nil {
		return signDecision{}, err
	}
	if kind == KindCa && (decision.KeyUsage != nil || decision.ExtKeyUsage != nil) {
		return signDecision{}, fmt.Errorf("%w: the policy returned usages for a CA certificate", opa.ErrUnavailable)
	}
	keyUsage, err := types.ParseKeyUsages(decision.KeyUsage)
	if err != nil {
		return signDecision{}, fmt.Errorf("%w: the policy returned an invalid key_usage: %v", opa.ErrUnavailable, err)
	}
	extKeyUsage, err := types.ParseExtKeyUsages(decision.ExtKeyUsage)
	if err != nil {
		return signDecision{}, fmt.Errorf("%w: the policy returned an invalid ext_key_usage: %v", opa.ErrUnavailable, err)
	}
	return signDecision{keyUsage: keyUsage, extKeyUsage: extKeyUsage}, nil
}

// askRevoke asks this CA's policy whether issuedCertificate may be revoked.
// The input is base plus "action" ("revoke"), "ca", "certificate" (its
// x509view) and "reason".
func (oneCa *OneCaType) askRevoke(ctx context.Context, base map[string]any, issuedCertificate *x509.Certificate, reason RevocationReason) error {
	input := oneCa.policyInput(base, ActionRevoke)
	input["certificate"] = x509view.FromCertificate(issuedCertificate)
	input["reason"] = reason.String()
	return oneCa.check(ctx, input)
}

// askRead asks this CA's policy whether issuedCertificate and its metadata may
// be shown. The input is base plus "action" ("read"), "ca", "certificate" (its
// x509view) and "metadata".
func (oneCa *OneCaType) askRead(ctx context.Context, base map[string]any, issuedCertificate *x509.Certificate, metadata Metadata) error {
	input := oneCa.policyInput(base, ActionRead)
	input["certificate"] = x509view.FromCertificate(issuedCertificate)
	input["metadata"] = metadata.policyValue()
	return oneCa.check(ctx, input)
}

// check asks the policy for a plain verdict: a decision with usages is a
// policy fault, refused.
func (oneCa *OneCaType) check(ctx context.Context, input map[string]any) error {
	decision, err := opa.Decide(ctx, oneCa.caConfig.Policy.Url, oneCa.caConfig.Policy.Timeout, input)
	if err == nil && (decision.KeyUsage != nil || decision.ExtKeyUsage != nil) {
		return fmt.Errorf("%w: the policy returned usages for a %s decision", opa.ErrUnavailable, input["action"])
	}
	return err
}
