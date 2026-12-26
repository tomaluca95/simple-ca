package caissuingprocess

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tomaluca95/simple-ca/internal/pemhelper"
)

// Bootstrapping an intermediate spans two CAs, so it cannot be one atomic step (the steps are
// in the README, "Crash-safe intermediate bootstrap"). The pending record names the one
// certificate, per child, that was issued and not yet published, so a restart guesses nothing
// from crt/: an issue_ca policy may have signed other CA certificates, and a CA deleted on
// purpose keeps its published certificate valid. A pending certificate the bootstrap would issue
// again is adopted, not reissued: a second certificate for the same key and configuration, and a
// CRL entry for the first, would change nothing about who can sign.

// pendingCaDirName is the repository-relative directory where a parent keeps,
// per child CA, the certificate it issued and the child has not yet published.
const pendingCaDirName = "pending-ca"

// The steps of an intermediate's bootstrap after which a crash leaves state on
// disk for the next start to settle.
const (
	bootstrapStepKeyWritten           = "key-written"
	bootstrapStepPendingRecorded      = "pending-recorded"
	bootstrapStepIssuanceRecorded     = "issuance-recorded"
	bootstrapStepCertificatePublished = "certificate-published"
	bootstrapStepCertificateCommitted = "certificate-committed"
)

// bootstrapCrashHook lets tests stop a bootstrap right after a step, the way a
// crash would: an error it returns aborts the load with whatever is on disk.
var bootstrapCrashHook func(caId string, step string) error

func bootstrapStep(caId string, step string) error {
	if bootstrapCrashHook == nil {
		return nil
	}
	return bootstrapCrashHook(caId, step)
}

func pendingChildPath(childId string) string {
	return filepath.Join(pendingCaDirName, childId+".crt.pem")
}

func (oneCa *OneCaType) pendingChildFilename(childId string) string {
	return filepath.Join(oneCa.dataDir, pendingChildPath(childId))
}

func (oneCa *OneCaType) writePendingChild(childId string, pemBytes []byte) error {
	oneCa.mu.Lock()
	defer oneCa.mu.Unlock()
	return atomicWriteFile(oneCa.pendingChildFilename(childId), pemBytes, os.FileMode(0o644))
}

// readPendingChild returns the certificate issued for childId and not yet
// published, or nil when there is none.
func (oneCa *OneCaType) readPendingChild(childId string) (*x509.Certificate, []byte, error) {
	pemBytes, err := os.ReadFile(oneCa.pendingChildFilename(childId))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	certificate, err := pemhelper.FromPemToCertificate(pemBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", oneCa.pendingChildFilename(childId), err)
	}
	return certificate, pemBytes, nil
}

func (oneCa *OneCaType) removePendingChild(childId string) error {
	oneCa.mu.Lock()
	defer oneCa.mu.Unlock()
	filename := oneCa.pendingChildFilename(childId)
	if err := os.Remove(filename); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return syncDir(filepath.Dir(filename))
}

// ensurePendingRecorded makes sure the pending certificate is also in crt/, the
// record revocation reads: a crash between the two writes of step 2 leaves only
// the pending record.
func (oneCa *OneCaType) ensurePendingRecorded(ctx context.Context, childId string, pending *x509.Certificate, pemBytes []byte) error {
	recorded, err := oneCa.readIssuedCertificate(pending.SerialNumber)
	switch {
	case err == nil:
		if !recorded.Equal(pending) {
			return fmt.Errorf("%w: the pending certificate for %q and crt/%s differ", ErrRevokeSerialMismatch, childId, pending.SerialNumber)
		}
		return nil
	case errors.Is(err, ErrUnknownSerial):
		return oneCa.recordIssuedCertificate(ctx, childId, pending, pemBytes, nil, nil)
	default:
		return err
	}
}

// adoptPendingChild settles a pending certificate before childId bootstraps.
// It returns the certificate as PEM when the child can adopt it, or nil after
// revoking it when it cannot, so the child asks for a new one.
func (oneCa *OneCaType) adoptPendingChild(
	ctx context.Context,
	childId string,
	template *x509.Certificate,
	publicKey crypto.PublicKey,
	compareNotBefore bool,
) ([]byte, error) {
	pending, pemBytes, err := oneCa.readPendingChild(childId)
	if err != nil || pending == nil {
		return nil, err
	}
	if !bytes.Equal(pending.RawIssuer, oneCa.caCertificate.RawSubject) || pending.CheckSignatureFrom(oneCa.caCertificate) != nil {
		return nil, fmt.Errorf("%w: %s is not signed by this CA", ErrCaCertificateMismatch, oneCa.pendingChildFilename(childId))
	}
	if err := oneCa.ensurePendingRecorded(ctx, childId, pending, pemBytes); err != nil {
		return nil, err
	}
	entry, err := oneCa.revocationEntry(pending.SerialNumber)
	if err != nil {
		return nil, err
	}
	revoked := entry != nil
	samePublicKey := false
	if comparable, ok := pending.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); ok {
		samePublicKey = comparable.Equal(publicKey)
	}
	if !revoked && samePublicKey && len(certificateTemplateDifferences(template, pending, compareNotBefore)) == 0 {
		oneCa.logger.InfoContext(ctx, "adopting the CA certificate issued before an interrupted bootstrap", "child", childId, "serial", pending.SerialNumber.String())
		return pemBytes, nil
	}
	if err := oneCa.retirePendingChild(ctx, childId, pending, revoked); err != nil {
		return nil, err
	}
	return nil, nil
}

// settlePendingChild runs once childId has published its certificate: a pending
// certificate that is the published one is done, any other was never published
// and is revoked.
func (oneCa *OneCaType) settlePendingChild(ctx context.Context, childId string, published *x509.Certificate) error {
	pending, pemBytes, err := oneCa.readPendingChild(childId)
	if err != nil || pending == nil {
		return err
	}
	if pending.Equal(published) {
		return oneCa.removePendingChild(childId)
	}
	if err := oneCa.ensurePendingRecorded(ctx, childId, pending, pemBytes); err != nil {
		return err
	}
	entry, err := oneCa.revocationEntry(pending.SerialNumber)
	if err != nil {
		return err
	}
	revoked := entry != nil
	return oneCa.retirePendingChild(ctx, childId, pending, revoked)
}

// retirePendingChild revokes a pending certificate the child will never serve,
// as superseded, and drops the pending record. The configuration is the
// authority here, as it is for the issuance, so no policy is asked.
func (oneCa *OneCaType) retirePendingChild(ctx context.Context, childId string, pending *x509.Certificate, alreadyRevoked bool) error {
	if !alreadyRevoked {
		oneCa.logger.WarnContext(ctx, "revoking a CA certificate issued before an interrupted bootstrap and never published", "child", childId, "serial", pending.SerialNumber.String())
		if err := oneCa.certificateIsRevocable(pending); err != nil {
			return err
		}
		if err := oneCa.revokeVerifiedCertificate(pending, ReasonSuperseded); err != nil {
			return err
		}
	}
	return oneCa.removePendingChild(childId)
}
