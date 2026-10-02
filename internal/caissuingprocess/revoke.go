package caissuingprocess

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"

	"github.com/tomaluca95/simple-ca/internal/pemhelper"
)

var ErrInvalidRevocationReason = errors.New("invalid revocation reason")

// RevocationReason is an RFC 5280 CRLReason code.
type RevocationReason int

// The reasons a revocation may give. certificateHold and removeFromCRL are
// left out because this CA never un-revokes, and aACompromise because it
// issues no attribute certificates.
const (
	ReasonUnspecified          RevocationReason = 0
	ReasonKeyCompromise        RevocationReason = 1
	ReasonCaCompromise         RevocationReason = 2
	ReasonAffiliationChanged   RevocationReason = 3
	ReasonSuperseded           RevocationReason = 4
	ReasonCessationOfOperation RevocationReason = 5
	ReasonPrivilegeWithdrawn   RevocationReason = 9
)

var revocationReasonNames = map[RevocationReason]string{
	ReasonUnspecified:          "unspecified",
	ReasonKeyCompromise:        "key_compromise",
	ReasonCaCompromise:         "ca_compromise",
	ReasonAffiliationChanged:   "affiliation_changed",
	ReasonSuperseded:           "superseded",
	ReasonCessationOfOperation: "cessation_of_operation",
	ReasonPrivilegeWithdrawn:   "privilege_withdrawn",
}

// String returns the name the API and the revocation index use.
func (reason RevocationReason) String() string {
	if name, known := revocationReasonNames[reason]; known {
		return name
	}
	return fmt.Sprintf("reason_%d", int(reason))
}

// ParseRevocationReason reads a reason name. An empty name is unspecified.
func ParseRevocationReason(name string) (RevocationReason, error) {
	if name == "" {
		return ReasonUnspecified, nil
	}
	for reason, reasonName := range revocationReasonNames {
		if reasonName == name {
			return reason, nil
		}
	}
	return 0, fmt.Errorf("%w: %q is not one of unspecified, key_compromise, ca_compromise, affiliation_changed, superseded, cessation_of_operation, privilege_withdrawn", ErrInvalidRevocationReason, name)
}

// RevokeCertificate revokes the certificate the caller presented, on the
// strength of the certificate itself: its serial is read from it, so there is
// nothing for a client to name and therefore nothing to disagree with. The
// policy is asked with input as the base of its decision (see askRevoke).
func (oneCa *OneCaType) RevokeCertificate(
	ctx context.Context,
	input map[string]any,
	issuedCertificate *x509.Certificate,
	reason RevocationReason,
) error {
	if issuedCertificate == nil {
		return fmt.Errorf("%w: no certificate", ErrCertificateNotIssuedByThisCa)
	}
	if err := oneCa.certificateIsRevocable(issuedCertificate); err != nil {
		return err
	}
	return oneCa.revokeAllowed(ctx, input, issuedCertificate, reason)
}

// RevokeSerial revokes the certificate stored under a serial. The serial names
// the file to read, so it is a claim about which certificate is meant, and it
// is checked against the certificate that file actually holds: a copy of a
// certificate under a second name must not revoke the copy's name, and a
// policy that reasons about a serial must be reasoning about the serial that
// ends up in the CRL. The policy is asked like RevokeCertificate's.
func (oneCa *OneCaType) RevokeSerial(ctx context.Context, input map[string]any, crtSerial *big.Int, reason RevocationReason) error {
	if crtSerial == nil {
		return fmt.Errorf("%w: no serial", ErrUnknownSerial)
	}
	if crtSerial.Cmp(oneCa.caCertificate.SerialNumber) == 0 {
		return fmt.Errorf("%w: revoke it at its parent", ErrCannotRevokeCaCertificate)
	}

	issuedCertificate, err := oneCa.readIssuedCertificate(crtSerial)
	if err != nil {
		return err
	}
	if err := oneCa.certificateIsRevocable(issuedCertificate); err != nil {
		return err
	}
	return oneCa.revokeAllowed(ctx, input, issuedCertificate, reason)
}

// readIssuedCertificate reads the certificate stored under serial in crt/,
// and checks the file holds the certificate with that serial.
func (oneCa *OneCaType) readIssuedCertificate(serial *big.Int) (*x509.Certificate, error) {
	certificateFilename := filepath.Join(oneCa.issuedCertificatesDir, serial.String()+".crt.pem")
	certificateContent, err := os.ReadFile(certificateFilename)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrUnknownSerial, serial.String())
		}
		return nil, err
	}
	issuedCertificate, err := pemhelper.FromPemToCertificate(certificateContent)
	if err != nil {
		return nil, err
	}
	if issuedCertificate.SerialNumber.Cmp(serial) != 0 {
		return nil, fmt.Errorf(
			"%w: %s holds a certificate with serial %s",
			ErrRevokeSerialMismatch,
			serial.String(),
			issuedCertificate.SerialNumber.String(),
		)
	}
	return issuedCertificate, nil
}

// revokeAllowed revokes a certificate known to be this CA's, and not the CA
// certificate itself, once the policy allows it.
func (oneCa *OneCaType) revokeAllowed(ctx context.Context, input map[string]any, issuedCertificate *x509.Certificate, reason RevocationReason) error {
	if _, known := revocationReasonNames[reason]; !known {
		return fmt.Errorf("%w: code %d", ErrInvalidRevocationReason, int(reason))
	}
	if err := oneCa.askRevoke(ctx, input, issuedCertificate, reason); err != nil {
		return err
	}
	return oneCa.revokeVerifiedCertificate(issuedCertificate, reason)
}

// revokeVerifiedCertificate is the part both revoking paths share, reached only
// once the certificate is known to be this CA's and not the CA certificate
// itself. The serial that goes into the CRL is the one on the certificate, not
// the one the request named, so what the policy was asked about and what is
// published are the same thing.
func (oneCa *OneCaType) revokeVerifiedCertificate(issuedCertificate *x509.Certificate, reason RevocationReason) error {
	serial := issuedCertificate.SerialNumber
	// The revocation is worth publishing only while the certificate it names
	// can still be valid, and that window ends at the certificate's own
	// notAfter -- already no later than the CA's, because issuance caps it
	// there. Recorded now so the entry can leave the published CRL on its own.
	revocationExpiresAt := issuedCertificate.NotAfter
	if oneCa.caCertificate.NotAfter.Before(revocationExpiresAt) {
		revocationExpiresAt = oneCa.caCertificate.NotAfter
	}
	return oneCa.gitCommitState(
		"revoke "+serial.String()+" ("+reason.String()+")",
		func() error {
			// Checked under the CA's lock, inside the commit, so two
			// concurrent revocations of one serial cannot both succeed: the
			// second is told, instead of re-signing the CRL for nothing and
			// having its reason silently dropped by the index's dedup.
			if entry, err := oneCa.revocationEntry(serial); err != nil {
				return err
			} else if entry != nil {
				return fmt.Errorf("%w: serial %s", ErrAlreadyRevoked, serial.String())
			}
			return updateCrl(
				oneCa.crlIndexFilename,
				oneCa.caFilenameCrl,
				oneCa.caConfig.CrlTtl,
				oneCa.caConfig.ClockSkew,
				oneCa.caCertificate,
				oneCa.caPrivateKey,
				[]oneRevocationRequest{{SerialNumber: serial, ExpiresAt: revocationExpiresAt, Reason: reason}},
			)
		},
	)
}

// certificateIsRevocable decides whether a certificate may be added to this
// CA's CRL, before the policy is asked and before anything is written.
//
// Two things are refused, and neither is a side effect of the verification
// below:
//
//   - The CA's own certificate. A CA cannot revoke itself; its parent can.
//   - A certificate this CA did not issue, so a serial from another CA, or from
//     no CA at all, cannot end up in this CA's CRL.
func (oneCa *OneCaType) certificateIsRevocable(issuedCertificate *x509.Certificate) error {
	if issuedCertificate.Equal(oneCa.caCertificate) {
		return fmt.Errorf(
			"%w: serial %s is the CA certificate itself",
			ErrCannotRevokeCaCertificate,
			issuedCertificate.SerialNumber.String(),
		)
	}
	if err := oneCa.signingContext().validate(issuedCertificate); err != nil {
		return fmt.Errorf("%w: %w", ErrCertificateNotIssuedByThisCa, err)
	}
	return nil
}
