package caissuingprocess

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/tomaluca95/simple-ca/internal/pemhelper"
	"github.com/tomaluca95/simple-ca/internal/types"
)

var oidNameConstraints = asn1.ObjectIdentifier{2, 5, 29, 30}

// newSerialNumber returns a random positive serial of up to 128 bits, for
// every certificate a CA signs, its own included.
func newSerialNumber() (*big.Int, error) {
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("failed to generate certificate serial: %w", err)
	}
	if serialNumber.Sign() == 0 {
		return nil, fmt.Errorf("generated invalid certificate serial: zero")
	}
	return serialNumber, nil
}

// subjectKeyId is the RFC 7093 method 1 key identifier: the leftmost 160 bits
// of the SHA-256 of the subjectPublicKey bit string.
func subjectKeyId(publicKey any) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(spki.PublicKey.Bytes)
	return digest[:20], nil
}

// caCertificateTemplate is the certificate the configuration describes for a
// CA holding publicKey. issuer is the parent's certificate, or nil for a root.
func caCertificateTemplate(
	caConfig types.CertificateAuthorityType,
	publicKey any,
	issuer *x509.Certificate,
) (*x509.Certificate, error) {
	nameConstraints := caConfig.NameConstraints
	permittedIPRanges, excludedIPRanges, err := nameConstraints.IPRanges()
	if err != nil {
		return nil, err
	}

	serialNumber, err := newSerialNumber()
	if err != nil {
		return nil, err
	}
	keyId, err := subjectKeyId(publicKey)
	if err != nil {
		return nil, err
	}
	authorityKeyId := keyId
	if issuer != nil {
		authorityKeyId = issuer.SubjectKeyId
	}

	// An intermediate without its own path_len takes the longest one its
	// issuer leaves room for, so it can always be issued; a root without one
	// is unconstrained.
	maxPathLen, maxPathLenZero := -1, false
	switch {
	case caConfig.PathLen != nil:
		maxPathLen = *caConfig.PathLen
		maxPathLenZero = maxPathLen == 0
	case issuer != nil && issuer.MaxPathLen > 0:
		maxPathLen = issuer.MaxPathLen - 1
		maxPathLenZero = maxPathLen == 0
	}

	now := time.Now()
	notBefore := now.Add(-caConfig.ClockSkew)
	if !caConfig.Validity.NotBefore.IsZero() {
		notBefore = caConfig.Validity.NotBefore.UTC().Truncate(time.Second)
	}
	return &x509.Certificate{
		Subject: pkix.Name{
			CommonName:         caConfig.Subject.CommonName,
			Country:            caConfig.Subject.Country,
			Organization:       caConfig.Subject.Organization,
			OrganizationalUnit: caConfig.Subject.OrganizationalUnit,
			Locality:           caConfig.Subject.Locality,
			Province:           caConfig.Subject.Province,
			StreetAddress:      caConfig.Subject.StreetAddress,
			PostalCode:         caConfig.Subject.PostalCode,
		},
		SerialNumber:   serialNumber,
		SubjectKeyId:   keyId,
		AuthorityKeyId: authorityKeyId,
		// A declared start is fixed when the certificate is signed and compared
		// on load. Without one, notBefore is backdated by the configured skew
		// so a verifier whose clock lags accepts a freshly issued certificate;
		// that dynamic fallback is not compared on load.
		NotBefore: notBefore,
		// Trimmed to whole seconds because that is what a certificate carries:
		// a configuration naming a finer instant would create a certificate
		// that the load check then refused as different from the config.
		NotAfter: caConfig.Validity.NotAfter.UTC().Truncate(time.Second),

		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            maxPathLen,
		MaxPathLenZero:        maxPathLenZero,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,

		PermittedDNSDomainsCritical: nameConstraints.Critical,
		PermittedDNSDomains:         nameConstraints.PermittedDNSDomains,
		ExcludedDNSDomains:          nameConstraints.ExcludedDNSDomains,
		PermittedIPRanges:           permittedIPRanges,
		ExcludedIPRanges:            excludedIPRanges,
		PermittedEmailAddresses:     nameConstraints.PermittedEmailAddresses,
		ExcludedEmailAddresses:      nameConstraints.ExcludedEmailAddresses,
		PermittedURIDomains:         nameConstraints.PermittedURIDomains,
		ExcludedURIDomains:          nameConstraints.ExcludedURIDomains,
	}, nil
}

// loadOrCreateCaCertificate returns the CA certificate stored in
// certificateFilename, creating it first when it is missing: self-signed for a
// root, signed by parent for an intermediate. A stored certificate must match
// the configuration and, for an intermediate, carry the parent's signature.
func loadOrCreateCaCertificate(
	ctx context.Context,
	logger *slog.Logger,
	caId string,
	certificateFilename string,
	caConfig types.CertificateAuthorityType,
	caPrivateKey crypto.Signer,
	parent *OneCaType,
) (*x509.Certificate, error) {
	var issuer *x509.Certificate
	if parent != nil {
		issuer = parent.caCertificate
	}
	templateCertificate, err := caCertificateTemplate(caConfig, caPrivateKey.Public(), issuer)
	if err != nil {
		return nil, err
	}
	if parent != nil {
		// An intermediate is listed on its parent's CRL and chains to its
		// parent's certificate, so it carries the parent's URLs, like a leaf
		// carries its issuer's. They are not compared with a stored
		// certificate: changing the parent's URLs does not re-issue its
		// children.
		templateCertificate.CRLDistributionPoints = parent.caConfig.CrlDistributionPoints
		templateCertificate.IssuingCertificateURL = parent.caConfig.IssuingCertificateUrls
	}

	_, statErr := os.Stat(certificateFilename)
	switch {
	case statErr == nil:
		logger.DebugContext(ctx, "CA certificate file exists", "filename", certificateFilename)
	case !os.IsNotExist(statErr):
		return nil, statErr
	default:
		if err := createCaCertificate(ctx, logger, caId, certificateFilename, templateCertificate, caPrivateKey, parent, !caConfig.Validity.NotBefore.IsZero()); err != nil {
			return nil, err
		}
	}
	return readCaCertificate(certificateFilename, templateCertificate, parent, !caConfig.Validity.NotBefore.IsZero())
}

// createCaCertificate signs the CA certificate (self-signed for a root, by parent for an
// intermediate) and writes it to certificateFilename.
func createCaCertificate(
	ctx context.Context,
	logger *slog.Logger,
	caId string,
	certificateFilename string,
	templateCertificate *x509.Certificate,
	caPrivateKey crypto.Signer,
	parent *OneCaType,
	compareNotBefore bool,
) error {
	// Only checked when the certificate is about to be created. A CA whose
	// expiry has passed must still load, so that what is left of its
	// issuance can be revoked; what must never happen is a CA born expired,
	// which is a config whose date was written once and then left behind.
	if !templateCertificate.NotAfter.After(time.Now()) {
		return fmt.Errorf(
			"%w: validity.not_after %s, refusing to sign a CA certificate that is already expired",
			ErrCaCertificateAlreadyExpired,
			templateCertificate.NotAfter.UTC().Format(time.RFC3339),
		)
	}
	if parent == nil {
		logger.InfoContext(ctx, "creating a self-signed root CA certificate", "filename", certificateFilename)
		der, err := x509.CreateCertificate(rand.Reader, templateCertificate, templateCertificate, caPrivateKey.Public(), caPrivateKey)
		if err != nil {
			return err
		}
		return writeCertificateFileExclusive(certificateFilename, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	pemBytes, err := parent.adoptPendingChild(ctx, caId, templateCertificate, caPrivateKey.Public(), compareNotBefore)
	if err != nil {
		return err
	}
	if pemBytes == nil {
		logger.InfoContext(ctx, "asking the parent CA to sign this CA's certificate", "filename", certificateFilename)
		if pemBytes, err = parent.issueConfiguredCa(ctx, caId, templateCertificate, caPrivateKey.Public()); err != nil {
			return err
		}
		if err := bootstrapStep(caId, bootstrapStepIssuanceRecorded); err != nil {
			return err
		}
	}
	if err := writeCertificateFileExclusive(certificateFilename, pemBytes); err != nil {
		return err
	}
	return bootstrapStep(caId, bootstrapStepCertificatePublished)
}

// readCaCertificate reads the stored CA certificate, which must match the configuration and,
// for an intermediate, carry the parent's signature.
func readCaCertificate(certificateFilename string, templateCertificate *x509.Certificate, parent *OneCaType, compareNotBefore bool) (*x509.Certificate, error) {
	certificateContent, err := os.ReadFile(certificateFilename)
	if err != nil {
		return nil, err
	}
	certificate, err := pemhelper.FromPemToCertificate(certificateContent)
	if err != nil {
		return nil, err
	}

	if differences := certificateTemplateDifferences(templateCertificate, certificate, compareNotBefore); len(differences) > 0 {
		return nil, fmt.Errorf("%w: %s differs in %s", ErrCaCertificateMismatch, certificateFilename, strings.Join(differences, ", "))
	}
	signer := certificate
	if parent != nil {
		signer = parent.caCertificate
	}
	if !bytes.Equal(certificate.RawIssuer, signer.RawSubject) {
		return nil, fmt.Errorf("%w: %s is not issued by %q", ErrCaCertificateMismatch, certificateFilename, signer.Subject.String())
	}
	if err := certificate.CheckSignatureFrom(signer); err != nil {
		return nil, fmt.Errorf("%w: %s does not carry the signature of %q: %v", ErrCaCertificateMismatch, certificateFilename, signer.Subject.String(), err)
	}
	return certificate, nil
}

func certificateTemplateDifferences(templateCertificate *x509.Certificate, certificate *x509.Certificate, compareNotBefore bool) []string {
	differences := []string{}
	// The expiry is the one value a load must not rebuild from the clock. The
	// configuration declares an instant, the certificate carries an instant, and
	// the two are compared as instants. A window measured from the load-time
	// now would be a different length on a different day of the month, which is
	// how a CA created on the 30th of a month stopped loading on the 1st of the
	// next one, refused by the tool that had signed it the day before.
	validity := "validity"
	if !certificate.NotAfter.Equal(templateCertificate.NotAfter) {
		validity = describeValidityDifference(certificate, templateCertificate)
	}
	notBeforeMismatch := compareNotBefore && !certificate.NotBefore.Equal(templateCertificate.NotBefore)
	for _, field := range []struct {
		name   string
		differ bool
	}{
		{"subject", !reflect.DeepEqual(certificate.Subject.ToRDNSequence(), templateCertificate.Subject.ToRDNSequence())},
		{"validity.not_before", notBeforeMismatch},
		{validity, !certificate.NotAfter.Equal(templateCertificate.NotAfter)},
		{"is_ca", certificate.IsCA != templateCertificate.IsCA},
		{"basic_constraints_valid", certificate.BasicConstraintsValid != templateCertificate.BasicConstraintsValid},
		{"path_len", certificate.MaxPathLen != templateCertificate.MaxPathLen ||
			(certificate.MaxPathLen == 0 && certificate.MaxPathLenZero != templateCertificate.MaxPathLenZero)},
		{"key_usage", certificate.KeyUsage != templateCertificate.KeyUsage},
		{"extended_key_usage", !reflect.DeepEqual(certificate.ExtKeyUsage, templateCertificate.ExtKeyUsage)},
		{"permitted_dns_domains", !reflect.DeepEqual(certificate.PermittedDNSDomains, templateCertificate.PermittedDNSDomains)},
		{"excluded_dns_domains", !reflect.DeepEqual(certificate.ExcludedDNSDomains, templateCertificate.ExcludedDNSDomains)},
		{"permitted_email_addresses", !reflect.DeepEqual(certificate.PermittedEmailAddresses, templateCertificate.PermittedEmailAddresses)},
		{"excluded_email_addresses", !reflect.DeepEqual(certificate.ExcludedEmailAddresses, templateCertificate.ExcludedEmailAddresses)},
		{"permitted_uri_domains", !reflect.DeepEqual(certificate.PermittedURIDomains, templateCertificate.PermittedURIDomains)},
		{"excluded_uri_domains", !reflect.DeepEqual(certificate.ExcludedURIDomains, templateCertificate.ExcludedURIDomains)},
		{"permitted_ip_ranges", !ipNetRangesEqual(certificate.PermittedIPRanges, templateCertificate.PermittedIPRanges)},
		{"excluded_ip_ranges", !ipNetRangesEqual(certificate.ExcludedIPRanges, templateCertificate.ExcludedIPRanges)},
		{"name_constraints_critical", nameConstraintsCriticalDiffers(templateCertificate, certificate)},
	} {
		if field.differ {
			differences = append(differences, field.name)
		}
	}
	return differences
}

// nameConstraintsCriticalDiffers compares the criticality of the extension; a
// certificate without it already differs in the constraints themselves, if any.
func nameConstraintsCriticalDiffers(templateCertificate *x509.Certificate, certificate *x509.Certificate) bool {
	for _, extension := range certificate.Extensions {
		if extension.Id.Equal(oidNameConstraints) {
			return extension.Critical != templateCertificate.PermittedDNSDomainsCritical
		}
	}
	return false
}

// describeValidityDifference names both instants, because the fix for a
// certificate that no longer matches the configuration is to declare the one the
// certificate carries, and that instant is otherwise buried in a file the
// operator has to go and open.
func describeValidityDifference(certificate *x509.Certificate, templateCertificate *x509.Certificate) string {
	return fmt.Sprintf(
		"validity (the certificate expires at %s, the configuration says %s)",
		certificate.NotAfter.UTC().Format(time.RFC3339),
		templateCertificate.NotAfter.UTC().Format(time.RFC3339),
	)
}

func ipNetRangesEqual(a []*net.IPNet, b []*net.IPNet) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].IP.String() != b[i].IP.String() || a[i].Mask.String() != b[i].Mask.String() {
			return false
		}
	}
	return true
}
