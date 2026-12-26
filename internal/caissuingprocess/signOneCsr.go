package caissuingprocess

import (
	"bytes"
	"context"
	"crypto"
	cryptorand "crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/tomaluca95/simple-ca/internal/pemhelper"
)

var ErrInvalidCsr = errors.New("invalid csr")
var ErrInvalidLifetime = errors.New("invalid certificate lifetime")
var ErrCertificateFileExists = errors.New("certificate file exists")
var ErrCertificateNotIssuedByThisCa = errors.New("certificate was not issued by this CA")
var ErrCannotRevokeCaCertificate = errors.New("the CA certificate itself cannot be revoked")

var oidExtensionKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}
var oidExtensionExtendedKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}

// signDecision is what an allowing policy may add to its verdict: the
// keyUsage and extendedKeyUsage a leaf gets when its CSR asks for none. Zero
// values add nothing.
type signDecision struct {
	keyUsage    x509.KeyUsage
	extKeyUsage []x509.ExtKeyUsage
}

// The kinds of certificate a CSR asks for: a CA certificate when its
// basicConstraints says cA, a leaf otherwise.
const (
	KindLeaf = "leaf"
	KindCa   = "ca"
)

// signingCa is what signing a certificate needs from a CA.
type signingCa struct {
	certificate *x509.Certificate
	key         crypto.Signer
	// chain is the issuing CA's certificate and its ancestors', without the
	// root; root is the trust anchor every issued certificate must reach.
	chain     []*x509.Certificate
	root      *x509.Certificate
	clockSkew time.Duration
	// crlDistributionPoints and issuingCertificateUrls are the CA's own
	// revocation and issuer URLs, written into everything it signs.
	crlDistributionPoints  []string
	issuingCertificateUrls []string
}

func signOneCsr(
	ctx context.Context,
	logger *slog.Logger,
	signing signingCa,
	csrPem []byte,
	notAfter time.Time,
	decide func(csr *x509.CertificateRequest, kind string, notAfter time.Time) (signDecision, error),
) (*x509.Certificate, []byte, error) {

	csr, err := pemhelper.FromPemToCertificateRequest(csrPem)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidCsr, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("%w: invalid CSR signature: %v", ErrInvalidCsr, err)
	}

	logger.DebugContext(ctx, "loading CSR", "subject", csr.Subject.String())

	serialNumber, err := newSerialNumber()
	if err != nil {
		return nil, nil, err
	}

	// The key's algorithm and strength are the policy's (input.csr.public_key);
	// a key Go cannot certify fails below, in x509.CreateCertificate.
	// What describes the issuer, not the subject, is the CA's to assert; a
	// CSR carrying it is refused instead of copied into the certificate.
	requestedExtensions, err := subjectRequestedExtensions(append(csr.Extensions, csr.ExtraExtensions...))
	if err != nil {
		return nil, nil, err
	}
	keyId, err := subjectKeyId(csr.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: subject key: %v", ErrInvalidCsr, err)
	}

	issuedAt := time.Now()
	if issuedAt.Before(signing.certificate.NotBefore) {
		return nil, nil, fmt.Errorf("%w: this CA is not valid before %s",
			ErrInvalidLifetime, signing.certificate.NotBefore.UTC().Format(time.RFC3339))
	}
	notAfterValue := notAfter.UTC()
	if err := checkLifetime(notAfterValue, issuedAt, signing.certificate.NotAfter); err != nil {
		return nil, nil, err
	}

	// RawSubject carries the CSR's subject as it was encoded: every attribute,
	// its order and its string types. pkix.Name re-encodes only the attributes
	// it has a field for and would silently drop the rest.
	crtTemplate := &x509.Certificate{
		RawSubject:   csr.RawSubject,
		Subject:      csr.Subject,
		SerialNumber: serialNumber,
		NotBefore:    issuedAt.Add(-signing.clockSkew),
		NotAfter:     notAfterValue,

		ExtraExtensions: requestedExtensions,
		DNSNames:        csr.DNSNames,
		EmailAddresses:  csr.EmailAddresses,
		IPAddresses:     csr.IPAddresses,
		URIs:            csr.URIs,

		SubjectKeyId:          keyId,
		CRLDistributionPoints: signing.crlDistributionPoints,
		IssuingCertificateURL: signing.issuingCertificateUrls,
	}

	kind, err := signing.allowedKind(requestedExtensions)
	if err != nil {
		return nil, nil, err
	}
	// The policy decides on the CSR before the CA key is touched, so a denied
	// request never burns a signature. The certificate is the CSR's subject
	// and extensions plus what the CA asserts, so the CSR is all there is to
	// decide on.
	decision, err := decide(csr, kind, notAfterValue)
	if err != nil {
		return nil, nil, err
	}
	// A leaf whose CSR names no usage gets the policy's.
	if kind == KindLeaf {
		applyDefaultUsages(crtTemplate, requestedExtensions, decision)
	}

	issuedCertificate, pemBytes, err := createAndValidateCertificate(ctx, logger, crtTemplate, signing, csr.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	if issuedCertificate.IsCA != (kind == KindCa) {
		return nil, nil, fmt.Errorf("%w: the issued certificate is not of the kind the CSR asked for", ErrInvalidCsr)
	}
	return issuedCertificate, pemBytes, nil
}

var oidExtensionBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}

// requestedKind is KindCa when the CSR's basicConstraints asserts cA, with
// the requested pathLenConstraint (-1 when absent).
func requestedKind(requestedExtensions []pkix.Extension) (string, int, error) {
	for _, extension := range requestedExtensions {
		if !extension.Id.Equal(oidExtensionBasicConstraints) {
			continue
		}
		var constraints struct {
			CA      bool `asn1:"optional"`
			PathLen int  `asn1:"optional,default:-1"`
		}
		if rest, err := asn1.Unmarshal(extension.Value, &constraints); err != nil || len(rest) > 0 {
			return "", 0, fmt.Errorf("%w: malformed basicConstraints", ErrInvalidCsr)
		}
		if constraints.CA {
			return KindCa, constraints.PathLen, nil
		}
	}
	return KindLeaf, -1, nil
}

// applyDefaultUsages sets the keyUsage, respectively extendedKeyUsage, of
// usages on template when the CSR's extensions name none.
func applyDefaultUsages(template *x509.Certificate, requestedExtensions []pkix.Extension, usages signDecision) {
	if usages.keyUsage != 0 && !extensionPresent(requestedExtensions, oidExtensionKeyUsage) {
		template.KeyUsage = usages.keyUsage
	}
	if len(usages.extKeyUsage) > 0 && !extensionPresent(requestedExtensions, oidExtensionExtendedKeyUsage) {
		template.ExtKeyUsage = usages.extKeyUsage
	}
}

// caAssertedExtensions are the extensions that describe the issuer or the
// issuance rather than the subject: the authority key identifier, where to
// find the issuer and its revocation information, the issuer's own names,
// and the Certificate Transparency and OCSP markers only the CA may set.
var caAssertedExtensions = map[string]string{
	"2.5.29.35":               "authorityKeyIdentifier",
	"2.5.29.31":               "cRLDistributionPoints",
	"2.5.29.46":               "freshestCRL",
	"2.5.29.18":               "issuerAltName",
	"1.3.6.1.5.5.7.1.1":       "authorityInfoAccess",
	"1.3.6.1.5.5.7.48.1.5":    "id-pkix-ocsp-nocheck",
	"1.3.6.1.4.1.11129.2.4.2": "signedCertificateTimestampList",
	"1.3.6.1.4.1.11129.2.4.3": "precertificate poison",
}

var oidExtensionSubjectKeyId = asn1.ObjectIdentifier{2, 5, 29, 14}

// subjectRequestedExtensions returns the CSR's extensions that go into the
// certificate. A CA-asserted extension or a repeated one makes the CSR
// invalid; a subjectKeyIdentifier is dropped, since the CA computes its own
// from the key the CSR proved possession of.
func subjectRequestedExtensions(extensions []pkix.Extension) ([]pkix.Extension, error) {
	seen := map[string]bool{}
	kept := make([]pkix.Extension, 0, len(extensions))
	for _, extension := range extensions {
		oid := extension.Id.String()
		if seen[oid] {
			return nil, fmt.Errorf("%w: extension %s appears more than once", ErrInvalidCsr, oid)
		}
		seen[oid] = true
		if name, asserted := caAssertedExtensions[oid]; asserted {
			return nil, fmt.Errorf("%w: the %s extension is set by the CA, not requested", ErrInvalidCsr, name)
		}
		if extension.Id.Equal(oidExtensionSubjectKeyId) {
			continue
		}
		kept = append(kept, extension)
	}
	return kept, nil
}

func extensionPresent(extensions []pkix.Extension, oid asn1.ObjectIdentifier) bool {
	for _, extension := range extensions {
		if extension.Id.Equal(oid) {
			return true
		}
	}
	return false
}

// allowsSubordinateCa refuses a CA certificate, with the given
// pathLenConstraint (-1 when absent), that the issuing CA's own constraint
// leaves no room for. x509 verification would not: the new certificate is
// checked as the end of its chain, where a CA certificate does not count
// against the constraint above it.
func (signing signingCa) allowsSubordinateCa(subordinatePathLen int) error {
	issuer := signing.certificate
	issuerHasLimit := issuer.MaxPathLen > 0 || (issuer.MaxPathLen == 0 && issuer.MaxPathLenZero)
	if !issuerHasLimit {
		return nil
	}
	if issuer.MaxPathLen == 0 {
		return fmt.Errorf("%w: this CA's path length constraint is 0, it cannot issue CA certificates", ErrInvalidCsr)
	}
	if subordinatePathLen < 0 || subordinatePathLen >= issuer.MaxPathLen {
		return fmt.Errorf("%w: a CA certificate issued here needs a path length constraint below %d", ErrInvalidCsr, issuer.MaxPathLen)
	}
	return nil
}

func createAndValidateCertificate(
	ctx context.Context,
	logger *slog.Logger,
	crtTemplate *x509.Certificate,
	signing signingCa,
	newCertificatePublicKey any,
) (*x509.Certificate, []byte, error) {
	derBytes, err := x509.CreateCertificate(
		cryptorand.Reader,
		crtTemplate,
		signing.certificate,
		newCertificatePublicKey,
		signing.key,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid certificate template for this CA: %v", ErrInvalidCsr, err)
	}
	issuedCertificate, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to parse generated certificate: %w", err)
	}

	if !issuedCertificate.IsCA {
		forbiddenLeafUsage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		if issuedCertificate.KeyUsage&forbiddenLeafUsage != 0 {
			return nil, nil, fmt.Errorf(
				"%w: leaf certificate must not carry keyCertSign or cRLSign",
				ErrInvalidCsr,
			)
		}
	}

	if err := signing.validate(issuedCertificate); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidCsr, err)
	}

	pemBytes, err := pemhelper.ToPem(issuedCertificate)
	if err != nil {
		return nil, nil, err
	}
	logger.DebugContext(ctx, "prepared certificate", "serial", issuedCertificate.SerialNumber.String())
	return issuedCertificate, pemBytes, nil
}

// validate reports whether a certificate is one this CA issued and would
// accept as valid: signed by this CA's key under its name, and valid through
// this CA's chain up to the root, every name and path length constraint on
// the way included. It says nothing about what the caller may do with the
// certificate, so each caller wraps it with the error of its own path: signing
// answers "invalid CSR" and revoking answers something else.
func (signing signingCa) validate(issuedCertificate *x509.Certificate) error {
	if !bytes.Equal(issuedCertificate.RawIssuer, signing.certificate.RawSubject) {
		return fmt.Errorf("the certificate names another issuer")
	}
	if err := issuedCertificate.CheckSignatureFrom(signing.certificate); err != nil {
		return fmt.Errorf("the certificate does not carry this CA's signature: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(signing.root)
	intermediates := x509.NewCertPool()
	for _, certificate := range signing.chain {
		intermediates.AddCert(certificate)
	}
	// Verified at the start of the certificate's validity, moved forward to
	// the latest start of a CA certificate above it: a CA created moments
	// ago with a smaller clock skew starts after the backdated notBefore of
	// what it signs.
	verifyAt := issuedCertificate.NotBefore
	for _, certificate := range append([]*x509.Certificate{signing.root}, signing.chain...) {
		if certificate.NotBefore.After(verifyAt) {
			verifyAt = certificate.NotBefore
		}
	}
	if _, err := issuedCertificate.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   verifyAt,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("certificate is not valid against issuer CA constraints: %v", err)
	}
	return nil
}

func writeCertificateFileExclusive(filename string, pemBytes []byte) error {
	return atomicWriteFileExclusive(filename, pemBytes, os.FileMode(0o644))
}

// checkLifetime refuses a notAfter that is not in the future or that is past the CA's own: a
// certificate does not outlive the CA that signs it (RFC 5280 §6.1.3: the chain would not
// verify past the CA's notAfter). Refused, not capped: the caller gets what it asked for or a
// clear error.
func checkLifetime(notAfter time.Time, issuedAt time.Time, caNotAfter time.Time) error {
	if !notAfter.After(issuedAt) {
		return fmt.Errorf("%w: not_after %s is not in the future", ErrInvalidLifetime, notAfter.Format(time.RFC3339))
	}
	if notAfter.After(caNotAfter) {
		return fmt.Errorf("%w: not_after %s is after this CA's notAfter %s",
			ErrInvalidLifetime, notAfter.Format(time.RFC3339), caNotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// allowedKind is the kind the CSR asks for, refused when it is a CA this CA may not sign.
func (signing signingCa) allowedKind(requestedExtensions []pkix.Extension) (string, error) {
	kind, requestedPathLen, err := requestedKind(requestedExtensions)
	if err != nil {
		return kind, err
	}
	if kind == KindCa {
		return kind, signing.allowsSubordinateCa(requestedPathLen)
	}
	return kind, nil
}
