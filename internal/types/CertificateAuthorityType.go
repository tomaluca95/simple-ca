package types

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// MaxClockSkew is the largest backdating window a CA may configure. Larger
// values push notBefore (and CRL thisUpdate) far into the past for every
// issuance, which weakens freshness checks without helping lagging verifiers.
const MaxClockSkew = time.Hour

// MinCrlTtl is the smallest crl_ttl a CA may configure. The published CRL is
// rewritten every crl_ttl/4, and each rewrite is a full revocation list: it
// signs, fsyncs, and commits to the CA's own git history. A crl_ttl below a
// few minutes therefore does not buy a fresher list, it buys a server that
// signs and commits as fast as the CPU allows while nobody is asking for
// anything -- measured at 67% of one core for a crl_ttl of 4ms, on an
// otherwise idle CA. Ten minutes keeps the refresh every 2m30s, which is
// finer than any client that polls a CRL, and refuses the values that can
// only be a mistake.
const MinCrlTtl = 10 * time.Minute

// DefaultIdempotencyWindow is how long a sign request's Idempotency-Key keeps
// answering with the certificate it produced, when idempotency_window is not set.
const DefaultIdempotencyWindow = 24 * time.Hour

// MaxIdempotencyWindow bounds idempotency_window. A record is kept on disk for
// the whole window, and a retry is a matter of minutes, not weeks.
const MaxIdempotencyWindow = 30 * 24 * time.Hour

type CertificateAuthorityType struct {
	// Parent is the id of the CA that signs this CA's certificate. Empty means
	// a self-signed root.
	Parent string `yaml:"parent"`

	Subject   CertificateAuthoritySubjectType  `yaml:"subject"`
	Validity  CertificateAuthorityValidityType `yaml:"validity"`
	KeyConfig KeyConfigType                    `yaml:"key_config"`
	CrlTtl    time.Duration                    `yaml:"crl_ttl"`
	ClockSkew time.Duration                    `yaml:"clock_skew"`

	// PathLen is the basicConstraints pathLenConstraint of this CA's
	// certificate: how many CA certificates may follow it in a chain. Unset
	// means no limit.
	PathLen *int `yaml:"path_len"`

	// IdempotencyWindow is how long a sign request carrying an Idempotency-Key
	// is answered again with the certificate it produced. Zero means
	// DefaultIdempotencyWindow.
	IdempotencyWindow time.Duration `yaml:"idempotency_window"`

	// CrlDistributionPoints and IssuingCertificateUrls are written into every
	// certificate this CA signs from a CSR, as the cRLDistributionPoints and
	// the caIssuers access of authorityInfoAccess: where a relying party
	// fetches this CA's CRL and its certificate. Unset means none.
	CrlDistributionPoints  []string `yaml:"crl_distribution_points"`
	IssuingCertificateUrls []string `yaml:"issuing_certificate_urls"`

	NameConstraints NameConstraintsType `yaml:"name_constraints"`

	// Policy is the OPA decision asked about every sign (leaf or CA),
	// revoke and read of this CA. Required.
	Policy *PolicyType `yaml:"policy"`
}

// NameConstraintsType is the nameConstraints extension of the CA certificate.
type NameConstraintsType struct {
	Critical                bool     `yaml:"critical"`
	PermittedDNSDomains     []string `yaml:"permitted_dns_domains"`
	ExcludedDNSDomains      []string `yaml:"excluded_dns_domains"`
	PermittedIPRanges       []string `yaml:"permitted_ip_ranges"`
	ExcludedIPRanges        []string `yaml:"excluded_ip_ranges"`
	PermittedEmailAddresses []string `yaml:"permitted_email_addresses"`
	ExcludedEmailAddresses  []string `yaml:"excluded_email_addresses"`
	PermittedURIDomains     []string `yaml:"permitted_uri_domains"`
	ExcludedURIDomains      []string `yaml:"excluded_uri_domains"`
}

// Empty reports whether no constraint is configured.
func (nameConstraints NameConstraintsType) Empty() bool {
	return len(nameConstraints.PermittedDNSDomains) == 0 &&
		len(nameConstraints.ExcludedDNSDomains) == 0 &&
		len(nameConstraints.PermittedIPRanges) == 0 &&
		len(nameConstraints.ExcludedIPRanges) == 0 &&
		len(nameConstraints.PermittedEmailAddresses) == 0 &&
		len(nameConstraints.ExcludedEmailAddresses) == 0 &&
		len(nameConstraints.PermittedURIDomains) == 0 &&
		len(nameConstraints.ExcludedURIDomains) == 0
}

// IPRanges parses the permitted and excluded IP ranges.
func (nameConstraints NameConstraintsType) IPRanges() (permitted []*net.IPNet, excluded []*net.IPNet, err error) {
	parse := func(cidrs []string) ([]*net.IPNet, error) {
		ranges := []*net.IPNet{}
		for _, cidr := range cidrs {
			_, parsed, err := net.ParseCIDR(cidr)
			if err != nil {
				return nil, err
			}
			ranges = append(ranges, parsed)
		}
		return ranges, nil
	}
	permitted, permittedErr := parse(nameConstraints.PermittedIPRanges)
	excluded, excludedErr := parse(nameConstraints.ExcludedIPRanges)
	return permitted, excluded, errors.Join(permittedErr, excludedErr)
}

// MaxPolicyTimeout bounds policy.timeout: a policy call runs inside an HTTP
// request.
const MaxPolicyTimeout = time.Minute

// PolicyType is one OPA decision: the URL of the rule, and the budget of one
// call, required.
type PolicyType struct {
	Url     string        `yaml:"url"`
	Timeout time.Duration `yaml:"timeout"`
}

// IdempotencyWindowOrDefault returns the configured window, or the default.
func (caConfig CertificateAuthorityType) IdempotencyWindowOrDefault() time.Duration {
	if caConfig.IdempotencyWindow == 0 {
		return DefaultIdempotencyWindow
	}
	return caConfig.IdempotencyWindow
}

// Validate returns one problem per invalid field, so the caller can report the
// whole configuration at once. Relations between CAs (parent, path length,
// validity nesting) are checked by ConfigFileType.Validate.
func (caConfig CertificateAuthorityType) Validate() []error {
	problems := []error{}

	if strings.TrimSpace(caConfig.Subject.CommonName) == "" {
		problems = append(problems, fmt.Errorf("%w: subject.common_name must not be empty", ErrInvalidConfig))
	}

	problems = append(problems, caConfig.KeyConfig.validate()...)

	if caConfig.CrlTtl < MinCrlTtl {
		problems = append(problems, fmt.Errorf(
			"%w: crl_ttl %s must be at least %s",
			ErrInvalidConfig, caConfig.CrlTtl, MinCrlTtl,
		))
	}

	if caConfig.ClockSkew < 0 {
		problems = append(problems, fmt.Errorf("%w: clock_skew must not be negative", ErrInvalidConfig))
	}
	if caConfig.ClockSkew > MaxClockSkew {
		problems = append(problems, fmt.Errorf("%w: clock_skew must not exceed %s", ErrInvalidConfig, MaxClockSkew))
	}

	if caConfig.PathLen != nil && *caConfig.PathLen < 0 {
		problems = append(problems, fmt.Errorf("%w: path_len must not be negative", ErrInvalidConfig))
	}

	if caConfig.IdempotencyWindow < 0 || caConfig.IdempotencyWindow > MaxIdempotencyWindow {
		problems = append(problems, fmt.Errorf("%w: idempotency_window must be between 0 and %s", ErrInvalidConfig, MaxIdempotencyWindow))
	}

	if caConfig.NameConstraints.Critical && caConfig.NameConstraints.Empty() {
		problems = append(problems, fmt.Errorf(
			"%w: name_constraints.critical is true but no constraint is set",
			ErrInvalidConfig,
		))
	}

	// The CA's expiry is a declared instant, so there is nothing to resolve and
	// nothing to compare against the clock here. Only a CA that does not exist
	// yet needs it to be in the future, and that is checked where the
	// certificate is created: an expired CA must still load, so that what is
	// left of its issuance can be revoked.
	if caConfig.Validity.NotAfter.IsZero() {
		problems = append(problems, fmt.Errorf(
			"%w: validity.not_after must be an ISO 8601 timestamp, for example 2027-10-01T00:00:00Z",
			ErrInvalidConfig,
		))
	}
	if !caConfig.Validity.NotBefore.IsZero() && !caConfig.Validity.NotAfter.IsZero() && !caConfig.Validity.NotAfter.After(caConfig.Validity.NotBefore) {
		problems = append(problems, fmt.Errorf(
			"%w: validity.not_before must be before validity.not_after",
			ErrInvalidConfig,
		))
	}

	problems = append(problems, caConfig.validatePolicy()...)

	return append(problems, caConfig.validateLists()...)
}

func (caConfig CertificateAuthorityType) validatePolicy() []error {
	return caConfig.Policy.validate("policy")
}

// validate checks one OPA policy block: URL and timeout are required. key is
// the configuration key the problem names (policy, discovery_policy).
func (policy *PolicyType) validate(key string) []error {
	if policy == nil {
		return []error{fmt.Errorf("%w: %s must be set", ErrInvalidConfig, key)}
	}
	problems := []error{}
	parsedUrl, err := url.Parse(policy.Url)
	if err != nil || (parsedUrl.Scheme != "http" && parsedUrl.Scheme != "https") || parsedUrl.Host == "" {
		problems = append(problems, fmt.Errorf("%w: %s.url %q is not a valid http(s) URL", ErrInvalidConfig, key, policy.Url))
	}
	if policy.Timeout <= 0 || policy.Timeout > MaxPolicyTimeout {
		problems = append(problems, fmt.Errorf("%w: %s.timeout must be a duration in (0, %s], such as 500ms", ErrInvalidConfig, key, MaxPolicyTimeout))
	}
	return problems
}

// validateLists checks every entry of the URL, IP range and name lists.
func (caConfig CertificateAuthorityType) validateLists() []error {
	// RFC 5280 §4.2.1.13 and §4.2.2.1: an HTTP URI names a DER file fetched without TLS,
	// since validating TLS would need the very revocation data it fetches.
	httpURL := func(entry string) bool {
		parsedUrl, err := url.Parse(entry)
		return err == nil && parsedUrl.Scheme == "http" && parsedUrl.Host != "" && parsedUrl.User == nil && parsedUrl.Fragment == ""
	}
	cidr := func(entry string) bool {
		_, _, err := net.ParseCIDR(entry)
		return err == nil
	}
	asciiName := func(entry string) bool {
		return entry != "" && !strings.ContainsFunc(entry, func(r rune) bool { return r <= ' ' || r > '~' })
	}
	constraints := caConfig.NameConstraints
	problems := []error{}
	for _, list := range []struct {
		name    string
		entries []string
		valid   func(string) bool
		want    string
	}{
		{"crl_distribution_points", caConfig.CrlDistributionPoints, httpURL, "is not an absolute http URL"},
		{"issuing_certificate_urls", caConfig.IssuingCertificateUrls, httpURL, "is not an absolute http URL"},
		{"name_constraints.permitted_ip_ranges", constraints.PermittedIPRanges, cidr, "is not a valid CIDR"},
		{"name_constraints.excluded_ip_ranges", constraints.ExcludedIPRanges, cidr, "is not a valid CIDR"},
		{"name_constraints.permitted_dns_domains", constraints.PermittedDNSDomains, asciiName, nameRule},
		{"name_constraints.excluded_dns_domains", constraints.ExcludedDNSDomains, asciiName, nameRule},
		{"name_constraints.permitted_email_addresses", constraints.PermittedEmailAddresses, asciiName, nameRule},
		{"name_constraints.excluded_email_addresses", constraints.ExcludedEmailAddresses, asciiName, nameRule},
		{"name_constraints.permitted_uri_domains", constraints.PermittedURIDomains, asciiName, nameRule},
		{"name_constraints.excluded_uri_domains", constraints.ExcludedURIDomains, asciiName, nameRule},
	} {
		for _, entry := range list.entries {
			if !list.valid(entry) {
				problems = append(problems, fmt.Errorf("%w: %s entry %q %s", ErrInvalidConfig, list.name, entry, list.want))
			}
		}
	}
	return problems
}

const nameRule = "must be a non-empty ASCII name without spaces"
