package caissuingprocess

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tomaluca95/simple-ca/internal/opa"
	"github.com/tomaluca95/simple-ca/internal/pemhelper"
	"github.com/tomaluca95/simple-ca/internal/types"
)

var ErrUnknownSerial = errors.New("unknown serial")

// ErrAlreadyRevoked reports a revocation of a certificate that is already in
// this CA's revocation index. The first revocation, and its reason, stand.
var ErrAlreadyRevoked = errors.New("certificate is already revoked")
var ErrCaCertificateMismatch = errors.New("CA certificate does not match the configuration")
var ErrCaCertificateAlreadyExpired = errors.New("the configured CA expiry is not in the future")
var ErrCaKeyMismatch = errors.New("CA private key does not match the CA certificate")
var ErrRevokeSerialMismatch = errors.New("the file stored for this serial holds a different certificate")

var ErrCaRevoked = errors.New("this CA's certificate has been revoked by its parent")

// caCertificateFilename is the repository-relative path of the CA's own
// certificate inside its data directory.
const caCertificateFilename = "ca.crt.pem"

type OneCaType struct {
	caId          string
	caConfig      types.CertificateAuthorityType
	caPrivateKey  crypto.Signer
	caCertificate *x509.Certificate

	// parent is the CA that signed this one, nil for a root. chain is this
	// CA's certificate followed by its ancestors', up to but excluding the
	// root: what a client appends to a leaf. root is the self-signed top.
	parent *OneCaType
	chain  []*x509.Certificate
	root   *x509.Certificate

	caDir                 string
	dataDir               string
	crlIndexFilename      string
	csrSpoolDir           string
	issuedCertificatesDir string
	idempotencyDir        string
	caFilenameCertificate string
	caFilenameCrl         string
	caFilenamePrivateKey  string

	mu sync.Mutex

	idempotencyKeys keyedMutex

	logger *slog.Logger
}

// Open validates the configuration, locks its data directory and loads every
// CA, parents before their children, so each intermediate can be signed by,
// and checked against, its parent. It creates whatever is missing: keys,
// certificates, CRLs. The returned function releases the lock.
func Open(ctx context.Context, logger *slog.Logger, configFile types.ConfigFileType) (map[string]*OneCaType, func() error, error) {
	if err := configFile.Validate(); err != nil {
		return nil, nil, err
	}
	unlock, err := LockDataDirectory(configFile.DataDirectory)
	if err != nil {
		return nil, nil, err
	}
	cas := map[string]*OneCaType{}
	for _, caId := range configFile.CaIdsParentsFirst() {
		caConfig := configFile.CertificateAuthorities[caId]
		oneCa, err := loadOneCa(ctx, logger, caId, configFile.DataDirectory, caConfig, cas[caConfig.Parent])
		if err != nil {
			return nil, nil, errors.Join(fmt.Errorf("CA %q: %w", caId, err), unlock())
		}
		cas[caId] = oneCa
	}
	return cas, unlock, nil
}

// loadOneCa loads one CA of a validated configuration, creating its key,
// certificate and CRL when they are missing. parent is the already loaded CA
// named by caConfig.Parent, or nil for a root.
func loadOneCa(
	ctx context.Context,
	logger *slog.Logger,
	caId string,
	dataDirectory string,
	caConfig types.CertificateAuthorityType,
	parent *OneCaType,
) (*OneCaType, error) {
	var oneCa OneCaType
	oneCa.caId = caId
	oneCa.parent = parent

	// Every log record of this CA is tagged with its caId.
	oneCa.logger = logger.With("ca_id", caId)

	oneCa.caConfig = caConfig

	if err := oneCa.createDirectories(dataDirectory); err != nil {
		return nil, err
	}
	if err := oneCa.loadKey(); err != nil {
		return nil, err
	}
	if err := bootstrapStep(caId, bootstrapStepKeyWritten); err != nil {
		return nil, err
	}

	if err := oneCa.loadCertificate(ctx); err != nil {
		return nil, err
	}

	if err := oneCa.UpdateCrl(); err != nil {
		return nil, err
	}
	if err := oneCa.PruneIdempotencyRecords(time.Now()); err != nil {
		return nil, err
	}

	oneCa.logger.InfoContext(ctx, "loaded CA",
		"subject", oneCa.caCertificate.Subject.String(),
		"issuer", oneCa.caCertificate.Issuer.String(),
		"serial", oneCa.caCertificate.SerialNumber.String(),
	)

	return &oneCa, nil
}

// gitCommitState runs one state change and records the CA's meaningful state,
// plus any paths the change produced, as a single commit. The CA certificate
// and the revocation index are always included, and the file list stays small,
// so a commit's tree does not grow with the certificates the CA has issued.
// The change runs under the CA lock, so state updates stay serialized.
func (oneCa *OneCaType) gitCommitState(
	msg string,
	runner func() error,
	extraPaths ...string,
) error {
	oneCa.mu.Lock()
	defer oneCa.mu.Unlock()

	if err := runner(); err != nil {
		return err
	}

	paths := []string{
		gitIgnoreFilename,
		caCertificateFilename,
		gitCRLIndexFilename,
	}
	paths = append(paths, extraPaths...)

	repo, gitWorktree, err := gitOpenRepository(oneCa.dataDir)
	if err != nil {
		return err
	}
	return gitCommitStateWorktree(repo, gitWorktree, msg, paths)
}

func (oneCa *OneCaType) UpdateCrl() error {
	if err := oneCa.gitCommitState(
		"crl update",
		func() error {
			if err := updateCrl(
				oneCa.crlIndexFilename,
				oneCa.caFilenameCrl,
				oneCa.caConfig.CrlTtl,
				oneCa.caConfig.ClockSkew,
				oneCa.caCertificate,
				oneCa.caPrivateKey,
				nil,
			); err != nil {
				return err
			}
			return nil
		},
	); err != nil {
		return err
	}
	return nil
}

// signatureFailedDirName is where a CSR lands when it fails in a way another
// run cannot fix: the policy refused it, its signature or lifetime is
// invalid, or its CA is revoked. Moving it out of the spool keeps the next run from
// failing for the same reason again, and the reason stays in the log line so
// the operator can find and repair the entry.
const signatureFailedDirName = "signature-failed"

// maxSpooledCsrBytes is the largest spool entry the CA will read. A CSR is a
// few kilobytes at most, and the HTTP path caps a sign request at the same
// size, so a spool entry past it is not a CSR this CA would have accepted
// anyway. The cap exists so one entry cannot decide how much memory a run uses.
const maxSpooledCsrBytes = 32 * 1024

// IssueAllCsrInQueue signs every entry the spool holds. An entry that fails in
// a way another run cannot fix is moved to the signature-failed directory and
// reported; an entry that fails transiently stays in the spool, is logged, and
// is retried on the next run; directories, entries that are not regular files
// or are larger than a CSR, and files that are not PEM are left where they are
// and skipped. Every reported error names its entry.
// input is the base of every policy decision it asks for.
func (oneCa *OneCaType) IssueAllCsrInQueue(ctx context.Context, input map[string]any) error {
	csrItems, err := os.ReadDir(oneCa.csrSpoolDir)
	if err != nil {
		return err
	}
	allErrors := []error{}
	for _, csrItem := range csrItems {
		if err := oneCa.issueSpoolEntry(ctx, input, csrItem); err != nil {
			allErrors = append(allErrors, fmt.Errorf("%s: %w", csrItem.Name(), err))
		}
	}
	return errors.Join(allErrors...)
}

// issueSpoolEntry signs one spool entry, moving it to the signature-failed directory when it
// fails permanently.
func (oneCa *OneCaType) issueSpoolEntry(ctx context.Context, input map[string]any, csrItem os.DirEntry) error {
	if csrItem.IsDir() {
		if csrItem.Name() != signatureFailedDirName {
			oneCa.logger.WarnContext(ctx, "skipping a directory in the CSR spool", "name", csrItem.Name())
		}
		return nil
	}
	csrFilename := filepath.Join(oneCa.csrSpoolDir, csrItem.Name())
	if isCsr, err := oneCa.spoolEntryIsPem(ctx, csrFilename, csrItem.Name()); !isCsr {
		return err
	}
	_, err := oneCa.SignCsrFile(ctx, input, csrFilename, time.Now().Add(SpoolCertificateLifetime))
	if err == nil {
		return nil
	}
	if !isPermanentSigningError(err) {
		oneCa.logger.WarnContext(ctx, "keeping a CSR in the spool to retry", "csr", csrItem.Name(), "err", err)
		return err
	}
	if moveErr := oneCa.moveFailedCsr(ctx, csrFilename, err); moveErr != nil {
		return fmt.Errorf("%w, then %v", err, moveErr)
	}
	return err
}

// spoolEntryIsPem reports whether a spool entry is a regular file of at most a CSR's size
// holding PEM; anything else is skipped and left where it is.
func (oneCa *OneCaType) spoolEntryIsPem(ctx context.Context, csrFilename string, name string) (bool, error) {
	// The entry is inspected before it is read, because a whole spool
	// entry goes into memory. One that is not a regular file is skipped --
	// a FIFO blocks the read forever and a device reads without end -- and
	// so is one larger than a CSR can be. The HTTP path caps a sign
	// request at the same size, so neither can be a CSR the CA would have
	// accepted. Both are left where they are, like any other stray file.
	csrFileInfo, err := os.Stat(csrFilename)
	if err != nil {
		return false, err
	}
	if !csrFileInfo.Mode().IsRegular() {
		oneCa.logger.WarnContext(ctx,
			"skipping a CSR spool entry that is not a regular file",
			"name", name,
			"mode", csrFileInfo.Mode().String(),
		)
		return false, nil
	}
	if csrFileInfo.Size() > maxSpooledCsrBytes {
		oneCa.logger.WarnContext(ctx,
			"skipping a CSR spool entry larger than a CSR can be",
			"name", name,
			"size", csrFileInfo.Size(),
			"max_bytes", maxSpooledCsrBytes,
		)
		return false, nil
	}

	// A stray file in the spool is not a CSR and cannot become one: leave
	// it where it is, but do not let it hold up the queue.
	fileContent, err := os.ReadFile(csrFilename)
	if err != nil {
		return false, err
	}
	if pemBlock, _ := pem.Decode(fileContent); pemBlock == nil {
		oneCa.logger.DebugContext(ctx, "skipping a non-PEM file in the CSR spool", "name", name)
		return false, nil
	}
	return true, nil
}

// moveFailedCsr moves a CSR that failed permanently out of the spool, into the
// signature-failed directory, and logs the reason next to the entry name. The
// destination keeps the entry's name, replacing an older copy of the same
// name: only the newest refusal is worth keeping.
func (oneCa *OneCaType) moveFailedCsr(ctx context.Context, csrFilename string, err error) error {
	failedDir := filepath.Join(oneCa.csrSpoolDir, signatureFailedDirName)
	if err := os.MkdirAll(failedDir, os.FileMode(0o755)); err != nil {
		return fmt.Errorf("creating %s: %w", failedDir, err)
	}
	destination := filepath.Join(failedDir, filepath.Base(csrFilename))
	if err := os.Remove(destination); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing %s: %w", destination, err)
	}
	if err := os.Rename(csrFilename, destination); err != nil {
		return fmt.Errorf("moving to %s: %w", destination, err)
	}
	oneCa.logger.WarnContext(ctx, "signature failed: moved out of the spool", "csr", filepath.Base(csrFilename), "err", err)
	return nil
}

// isPermanentSigningError reports whether a signing failure will outlive a
// retry: an invalid CSR or lifetime is the entry's own fault, a revoked CA stays revoked, and a refused
// authorization is the policy's verdict on this very entry. Anything else is kept in the spool and retried.
func isPermanentSigningError(err error) bool {
	return errors.Is(err, ErrInvalidCsr) ||
		errors.Is(err, ErrInvalidLifetime) ||
		errors.Is(err, ErrCaRevoked) ||
		errors.Is(err, opa.ErrNotAuthorized)
}

// SpoolCertificateLifetime is the lifetime of a certificate signed from the
// CSR spool, which has no request to carry one; the policy sees it as
// not_after and lifetime_seconds like any other.
const SpoolCertificateLifetime = time.Hour

// SignCsrFile signs the CSR stored in csrFilename and removes the file in the
// same state change that records the certificate, so a spooled CSR is either
// still in the spool or issued, never both. It returns the leaf as PEM.
func (oneCa *OneCaType) SignCsrFile(ctx context.Context, input map[string]any, csrFilename string, notAfter time.Time) ([]byte, error) {
	csrPem, err := os.ReadFile(csrFilename)
	if err != nil {
		return nil, err
	}
	certificate, err := oneCa.signCsr(ctx, input, csrPem, notAfter, nil, func(*x509.Certificate) error {
		return os.Remove(csrFilename)
	})
	if err != nil {
		return nil, err
	}
	return pemhelper.ToPem(certificate)
}

// SignCsrPem signs a CSR held in memory and returns the leaf as PEM. Nothing
// about the request touches the disk until the certificate is issued. The
// caller's metadata (nil for none) is validated, stored beside the issued
// certificate and recorded in the same commit, and shown to the policy, which
// gets input as the base of its decision (see askSign). With an
// idempotencyKey (nil for none) a repeated request answers with the
// certificate the first one produced (see signCsrIdempotent).
func (oneCa *OneCaType) SignCsrPem(ctx context.Context, input map[string]any, idempotencyKey *string, csrPem []byte, notAfter time.Time, metadata Metadata) ([]byte, error) {
	if idempotencyKey != nil {
		return oneCa.signCsrIdempotent(ctx, input, *idempotencyKey, csrPem, notAfter, metadata)
	}
	certificate, err := oneCa.signCsr(ctx, input, csrPem, notAfter, metadata, nil)
	if err != nil {
		return nil, err
	}
	return pemhelper.ToPem(certificate)
}

func (oneCa *OneCaType) signCsr(
	ctx context.Context,
	input map[string]any,
	csrPem []byte,
	notAfter time.Time,
	metadata Metadata,
	afterIssue func(*x509.Certificate) error,
) (*x509.Certificate, error) {
	if err := metadata.Validate(); err != nil {
		return nil, err
	}
	if err := oneCa.notRevokedByAncestor(); err != nil {
		return nil, err
	}
	proposedCertificate, pemBytes, err := signOneCsr(
		ctx,
		oneCa.logger,
		oneCa.signingContext(),
		csrPem,
		notAfter,
		func(csr *x509.CertificateRequest, kind string, notAfter time.Time) (signDecision, error) {
			return oneCa.askSign(ctx, input, csr, kind, notAfter, metadata)
		},
	)
	if err != nil {
		return nil, err
	}

	if err := oneCa.recordIssuedCertificate(ctx, "", proposedCertificate, pemBytes, metadata, afterIssue); err != nil {
		return nil, err
	}
	return proposedCertificate, nil
}

// recordIssuedCertificate writes an issued certificate, and its metadata when
// there is any, into crt/ and commits them, running afterIssue in the same
// state change. childId names the child CA a CA certificate was issued for, ""
// for any other: its pending record, written beforehand, joins the commit.
func (oneCa *OneCaType) recordIssuedCertificate(
	ctx context.Context,
	childId string,
	certificate *x509.Certificate,
	pemBytes []byte,
	metadata Metadata,
	afterIssue func(*x509.Certificate) error,
) error {
	serial := certificate.SerialNumber.String()
	certificateFilename := filepath.Join(oneCa.issuedCertificatesDir, serial+".crt.pem")
	paths := []string{
		filepath.Join(gitCertificatesDirName, serial+".crt.pem"),
		filepath.Join(gitCertificatesDirName, serial+metadataFileSuffix),
	}
	if childId != "" {
		paths = append(paths, pendingChildPath(childId))
	}
	return oneCa.gitCommitState(
		gitIssueCommitMessage(childId, certificate, metadata),
		func() error {
			if err := writeMetadataFile(oneCa.issuedCertificatesDir, serial, metadata); err != nil {
				return err
			}
			oneCa.logger.DebugContext(ctx, "writing issued certificate", "filename", certificateFilename)
			if err := writeCertificateFileExclusive(certificateFilename, pemBytes); err != nil {
				return err
			}
			if afterIssue != nil {
				return afterIssue(certificate)
			}
			return nil
		},
		paths...,
	)
}

// issueConfiguredCa signs the certificate of a child CA named in the
// configuration. The configuration is the authority here, so no policy is
// asked; the certificate is recorded like any other this CA issues, which is
// what lets this CA revoke it and list it in its CRL.
func (oneCa *OneCaType) issueConfiguredCa(
	ctx context.Context,
	childId string,
	template *x509.Certificate,
	publicKey any,
) ([]byte, error) {
	if err := oneCa.notRevokedByAncestor(); err != nil {
		return nil, err
	}
	signing := oneCa.signingContext()
	pathLen := template.MaxPathLen
	if pathLen == 0 && !template.MaxPathLenZero {
		pathLen = -1
	}
	if err := signing.allowsSubordinateCa(pathLen); err != nil {
		return nil, err
	}
	certificate, pemBytes, err := createAndValidateCertificate(ctx, oneCa.logger, template, signing, publicKey)
	if err != nil {
		return nil, err
	}
	// The pending record is written first, so that from the moment the
	// certificate exists on disk the next start knows which child it belongs
	// to and that the child has not published it yet (see caBootstrap.go).
	if err := oneCa.writePendingChild(childId, pemBytes); err != nil {
		return nil, err
	}
	if err := bootstrapStep(childId, bootstrapStepPendingRecorded); err != nil {
		return nil, err
	}
	if err := oneCa.recordIssuedCertificate(ctx, childId, certificate, pemBytes, nil, nil); err != nil {
		return nil, err
	}
	return pemBytes, nil
}

// signingContext is what signing a certificate needs from this CA.
func (oneCa *OneCaType) signingContext() signingCa {
	return signingCa{
		certificate: oneCa.caCertificate,
		key:         oneCa.caPrivateKey,
		chain:       oneCa.chain,
		root:        oneCa.root,
		clockSkew:   oneCa.caConfig.ClockSkew,

		crlDistributionPoints:  oneCa.caConfig.CrlDistributionPoints,
		issuingCertificateUrls: oneCa.caConfig.IssuingCertificateUrls,
	}
}

// notRevokedByAncestor refuses to sign with a CA whose certificate, or the
// certificate of any CA above it, is in its parent's revocation index. Such a
// CA still loads and still publishes its CRL, so the certificates it issued
// can be revoked, but it issues nothing new.
func (oneCa *OneCaType) notRevokedByAncestor() error {
	for current := oneCa; current.parent != nil; current = current.parent {
		entry, err := current.parent.revocationEntry(current.caCertificate.SerialNumber)
		if err != nil {
			return err
		}
		if entry != nil {
			return fmt.Errorf("%w: CA %q (serial %s) is revoked by %q", ErrCaRevoked, current.caId, current.caCertificate.SerialNumber, current.parent.caId)
		}
	}
	return nil
}

// revocationEntry returns serial's entry in this CA's revocation index, the
// one record of every revocation, or nil when serial is not revoked. The index
// is replaced atomically, so it is read without the CA's lock.
func (oneCa *OneCaType) revocationEntry(serial *big.Int) (*oneRevokedCertInfoType, error) {
	entries, err := readCrlIndex(oneCa.crlIndexFilename)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.SerialNumber != nil && entry.SerialNumber.Cmp(serial) == 0 {
			return &entry, nil
		}
	}
	return nil, nil
}

// GetCrlPemAndModTime returns the CRL as PEM together with the modification
// time of the file it was read from. A missing file is an error, not an empty
// body: a client that receives a zero-length CRL reads "nothing is revoked"
// from it, which is the wrong answer in the one direction that matters. The content and the modification time
// come from the same open file, so the pair is coherent even while the
// background refresher replaces the CRL: the reader keeps the inode it opened,
// and the file the refresh writes is only visible to the next request.
func (oneCa *OneCaType) GetCrlPemAndModTime() ([]byte, time.Time, error) {
	crlFile, err := os.Open(oneCa.caFilenameCrl)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer crlFile.Close()

	fileContent, err := io.ReadAll(crlFile)
	if err != nil {
		return nil, time.Time{}, err
	}
	fileInfo, err := crlFile.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	return fileContent, fileInfo.ModTime(), nil
}

// CertificatePem returns this CA's own certificate.
func (oneCa *OneCaType) CertificatePem() ([]byte, error) {
	return pemhelper.ToPem(oneCa.caCertificate)
}

// ChainPem returns the certificates a client appends to a leaf this CA issued:
// this CA's certificate and its ancestors', nearest first, without the root.
// A root's chain is empty.
func (oneCa *OneCaType) ChainPem() ([]byte, error) {
	return certificatesPem(oneCa.chain)
}

// RootPem returns the self-signed certificate at the top of this CA's chain.
func (oneCa *OneCaType) RootPem() ([]byte, error) {
	return pemhelper.ToPem(oneCa.root)
}

func certificatesPem(certificates []*x509.Certificate) ([]byte, error) {
	bundle := []byte{}
	for _, certificate := range certificates {
		pemBytes, err := pemhelper.ToPem(certificate)
		if err != nil {
			return nil, err
		}
		bundle = append(bundle, pemBytes...)
	}
	return bundle, nil
}

// createDirectories creates the data directory and this CA's directories under it.
func (oneCa *OneCaType) createDirectories(dataDirectory string) error {
	absDataDirectory, err := filepath.Abs(dataDirectory)
	if err != nil {
		return err
	}

	dataDirectoryInfo, err := os.Stat(absDataDirectory)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s: %w", dataDirectory, err)
		}
		if err := os.MkdirAll(absDataDirectory, os.FileMode(0o711)); err != nil {
			return fmt.Errorf("%s: %w", dataDirectory, err)
		}
	} else if !dataDirectoryInfo.IsDir() {
		return fmt.Errorf("%s is not a directory", dataDirectory)
	}

	oneCa.caDir = filepath.Join(absDataDirectory, oneCa.caId)

	oneCa.dataDir = filepath.Join(oneCa.caDir, "data")

	oneCa.crlIndexFilename = filepath.Join(oneCa.dataDir, gitCRLIndexFilename)
	oneCa.csrSpoolDir = filepath.Join(oneCa.dataDir, "csr")
	oneCa.issuedCertificatesDir = filepath.Join(oneCa.dataDir, gitCertificatesDirName)
	oneCa.idempotencyDir = filepath.Join(oneCa.dataDir, idempotencyDirName)
	oneCa.caFilenameCertificate = filepath.Join(oneCa.dataDir, caCertificateFilename)

	oneCa.caFilenameCrl = filepath.Join(oneCa.caDir, "ca.crl.pem")
	oneCa.caFilenamePrivateKey = filepath.Join(oneCa.caDir, "ca.key.pem")

	for _, directory := range []struct {
		path string
		mode os.FileMode
	}{
		{oneCa.caDir, 0o711},
		{oneCa.dataDir, 0o711},
		{oneCa.csrSpoolDir, 0o755},
		{oneCa.issuedCertificatesDir, 0o755},
		{oneCa.idempotencyDir, 0o700},
		{filepath.Join(oneCa.dataDir, pendingCaDirName), 0o755},
	} {
		if err := os.MkdirAll(directory.path, directory.mode); err != nil {
			return fmt.Errorf("%s: %w", directory.path, err)
		}
	}
	// The .gitignore keeps the rest of the working set out of `git status`,
	// which is why the on-disk certificates are not listed as untracked.
	return atomicWriteFile(filepath.Join(oneCa.dataDir, gitIgnoreFilename), []byte(gitIgnoreContents()), os.FileMode(0o644))
}

// loadKey loads or creates the CA key.
func (oneCa *OneCaType) loadKey() error {
	// The key and the certificate are created together, so a certificate next to
	// a missing key means the key was lost. Generating a new one here would
	// quietly replace the CA with one that cannot sign for the certificate
	// clients already trust, so it is refused and the operator is told which
	// two files belong together.
	if err := caKeyPresentForCertificate(
		oneCa.caFilenamePrivateKey,
		oneCa.caFilenameCertificate,
	); err != nil {
		return err
	}

	caPrivateKey, err := loadOrCreateKey(oneCa.logger, oneCa.caFilenamePrivateKey, oneCa.caConfig.KeyConfig)
	oneCa.caPrivateKey = caPrivateKey
	return err
}

// loadCertificate loads or creates the CA certificate and sets the chain.
func (oneCa *OneCaType) loadCertificate(ctx context.Context) error {
	if err := oneCa.gitCommitState(
		"load CA",
		func() error {
			caCertificate, err := loadOrCreateCaCertificate(
				ctx,
				oneCa.logger,
				oneCa.caId,
				oneCa.caFilenameCertificate,
				oneCa.caConfig,
				oneCa.caPrivateKey,
				oneCa.parent,
			)
			if err != nil {
				return err
			}
			// Checked on every load, including a CA created by this very
			// call, so a CA only ever serves with a key that matches the
			// certificate it publishes.
			if err := caPrivateKeyMatchesCertificate(
				oneCa.caPrivateKey,
				caCertificate,
				oneCa.caFilenamePrivateKey,
				oneCa.caFilenameCertificate,
			); err != nil {
				return err
			}
			oneCa.caCertificate = caCertificate
			return nil
		},
	); err != nil {
		return err
	}

	if oneCa.parent != nil {
		if err := bootstrapStep(oneCa.caId, bootstrapStepCertificateCommitted); err != nil {
			return err
		}
		if err := oneCa.parent.settlePendingChild(ctx, oneCa.caId, oneCa.caCertificate); err != nil {
			return err
		}
	}

	if oneCa.parent == nil {
		oneCa.root = oneCa.caCertificate
		oneCa.chain = []*x509.Certificate{}
	} else {
		oneCa.root = oneCa.parent.root
		oneCa.chain = append([]*x509.Certificate{oneCa.caCertificate}, oneCa.parent.chain...)
	}
	return nil
}
