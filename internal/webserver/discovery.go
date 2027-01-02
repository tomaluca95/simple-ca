package webserver

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/tomaluca95/simple-ca/internal/caissuingprocess"
	"github.com/tomaluca95/simple-ca/internal/opa"
	"github.com/tomaluca95/simple-ca/internal/types"
)

// discoveryRoute is the CA discovery document. It lives under /ca/ so an
// upstream proxy that already forwards /ca/ to this server needs no new route.
const discoveryRoute = "/ca/index.json"

// DiscoveryAction is the action the discovery policy sees as input.action.
const DiscoveryAction = "list"

// activeStatus is the only status listed: discovery serves usable CAs.
const activeStatus = "active"

type discoveryHandler struct {
	logger *slog.Logger
	policy types.PolicyType
	cas    map[string]*caissuingprocess.OneCaType
}

type discoveryLinks struct {
	CaPem    string `json:"ca_pem"`
	ChainPem string `json:"chain_pem"`
	RootPem  string `json:"root_pem"`
	CrlPem   string `json:"crl_pem"`
}

type discoveryCertificateAuthority struct {
	ID         string         `json:"id"`
	Parent     *string        `json:"parent"`
	Status     string         `json:"status"`
	CommonName string         `json:"common_name"`
	KeyType    string         `json:"key_type"`
	NotBefore  string         `json:"not_before"`
	NotAfter   string         `json:"not_after"`
	Links      discoveryLinks `json:"links"`
}

type discoveryResponse struct {
	CertificateAuthorities []discoveryCertificateAuthority `json:"certificate_authorities"`
}

// Index serves the active CAs, after the discovery policy allows the request.
// The links are relative to this document's directory, so they resolve the
// same behind a proxy that rewrites the public path prefix.
func (handler *discoveryHandler) Index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	input := requestPolicyInput(r)
	input["action"] = DiscoveryAction
	decision, err := opa.Decide(r.Context(), handler.policy.Url, handler.policy.Timeout, input)
	if err != nil {
		answerFailure(handler.logger, w, r, "listing the certificate authorities", err)
		return
	}
	if decision.KeyUsage != nil || decision.ExtKeyUsage != nil {
		answerFailure(handler.logger, w, r, "listing the certificate authorities",
			fmt.Errorf("%w: the policy returned usages for a %s decision", opa.ErrUnavailable, DiscoveryAction))
		return
	}

	caIds := make([]string, 0, len(handler.cas))
	for caId := range handler.cas {
		caIds = append(caIds, caId)
	}
	slices.Sort(caIds)

	now := time.Now()
	entries := []discoveryCertificateAuthority{}
	for _, caId := range caIds {
		info, err := handler.cas[caId].Info(now)
		if err != nil {
			answerFailure(handler.logger, w, r, "listing the certificate authorities", err)
			return
		}
		if info.Active {
			entries = append(entries, discoveryCertificateAuthorityEntry(info))
		}
	}
	writeJSON(w, http.StatusOK, discoveryResponse{CertificateAuthorities: entries})
}

func discoveryCertificateAuthorityEntry(info caissuingprocess.CertificateAuthorityInfo) discoveryCertificateAuthority {
	var parent *string
	if info.Parent != "" {
		parentValue := info.Parent
		parent = &parentValue
	}
	escapedId := url.PathEscape(info.ID)
	return discoveryCertificateAuthority{
		ID:         info.ID,
		Parent:     parent,
		Status:     activeStatus,
		CommonName: info.CommonName,
		KeyType:    info.KeyType,
		NotBefore:  info.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:   info.NotAfter.UTC().Format(time.RFC3339),
		Links: discoveryLinks{
			CaPem:    escapedId + "/ca.pem",
			ChainPem: escapedId + "/chain.pem",
			RootPem:  escapedId + "/root.pem",
			CrlPem:   escapedId + "/crl.pem",
		},
	}
}
