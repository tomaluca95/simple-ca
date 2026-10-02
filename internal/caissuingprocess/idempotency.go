package caissuingprocess

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tomaluca95/simple-ca/internal/pemhelper"
	"github.com/tomaluca95/simple-ca/strict"
)

// idempotencyDirName is the directory, inside the CA's data directory, that
// holds one record per Idempotency-Key still inside its window. It is left out
// of git: a record only points at a certificate, and the certificate is
// committed with the issuance.
const idempotencyDirName = "idempotency"

// MaxIdempotencyKeyLength bounds an Idempotency-Key.
const MaxIdempotencyKeyLength = 255

var ErrInvalidIdempotencyKey = errors.New("invalid Idempotency-Key")
var ErrIdempotencyKeyReused = errors.New("the Idempotency-Key was already used for a different request")

// idempotencyRecord ties an Idempotency-Key to the request it came with and
// the certificate that request produced.
type idempotencyRecord struct {
	RequestSha256 string    `json:"request_sha256"`
	Serial        string    `json:"serial"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// validIdempotencyKey reports whether key may be used as an Idempotency-Key:
// 1 to MaxIdempotencyKeyLength printable ASCII characters.
func validIdempotencyKey(key string) bool {
	if key == "" || len(key) > MaxIdempotencyKeyLength {
		return false
	}
	for _, character := range key {
		if character < 0x20 || character > 0x7e {
			return false
		}
	}
	return true
}

// signCsrIdempotent signs a CSR like SignCsrPem, and remembers the result under idempotencyKey for the CA's idempotency window: the same
// key with the same CSR, notAfter and metadata answers with the same
// certificate instead of signing a second one, the same key with anything else
// is refused. The policy is asked
// again about the stored certificate, so a replay is refused whenever a fresh
// request would be. Requests with the same key are served one at a time, so a
// retry racing the original waits for it rather than signing twice.
func (oneCa *OneCaType) signCsrIdempotent(
	ctx context.Context,
	input map[string]any,
	idempotencyKey string,
	csrPem []byte,
	notAfter time.Time,
	metadata Metadata,
) ([]byte, error) {
	if !validIdempotencyKey(idempotencyKey) {
		return nil, fmt.Errorf("%w: it must be 1 to %d printable ASCII characters", ErrInvalidIdempotencyKey, MaxIdempotencyKeyLength)
	}
	if err := metadata.Validate(); err != nil {
		return nil, err
	}
	block, _ := pem.Decode(csrPem)
	if block == nil {
		return nil, fmt.Errorf("%w: no PEM block", ErrInvalidCsr)
	}
	requestDigest := idempotencyRequestDigest(block.Bytes, notAfter, metadata)
	keyDigest := sha256.Sum256([]byte(idempotencyKey))
	recordFilename := filepath.Join(oneCa.idempotencyDir, hex.EncodeToString(keyDigest[:])+".json")

	unlock := oneCa.idempotencyKeys.lock(recordFilename)
	defer unlock()

	now := time.Now()
	record, found, err := readIdempotencyRecord(recordFilename, now)
	if err != nil {
		return nil, err
	}
	if found {
		if record.RequestSha256 != requestDigest {
			return nil, ErrIdempotencyKeyReused
		}
		return oneCa.replayIdempotentSign(ctx, input, record, csrPem, metadata)
	}

	certificate, err := oneCa.signCsr(ctx, input, csrPem, notAfter, metadata, func(issued *x509.Certificate) error {
		return writeIdempotencyRecord(recordFilename, idempotencyRecord{
			RequestSha256: requestDigest,
			Serial:        issued.SerialNumber.String(),
			ExpiresAt:     now.Add(oneCa.caConfig.IdempotencyWindowOrDefault()).UTC(),
		})
	})
	if err != nil {
		return nil, err
	}
	oneCa.logger.InfoContext(ctx, "issued certificate", "serial", certificate.SerialNumber.String(), "idempotent", true)
	return pemhelper.ToPem(certificate)
}

func (oneCa *OneCaType) replayIdempotentSign(ctx context.Context, input map[string]any, record idempotencyRecord, csrPem []byte, metadata Metadata) ([]byte, error) {
	serial, ok := new(big.Int).SetString(record.Serial, 10)
	if !ok {
		return nil, fmt.Errorf("idempotency record names an invalid serial %q", record.Serial)
	}
	if err := oneCa.notRevokedByAncestor(); err != nil {
		return nil, err
	}
	// A record naming no readable certificate is a broken data directory,
	// not a request the client got wrong.
	certificate, err := oneCa.readIssuedCertificate(serial)
	if err != nil {
		return nil, fmt.Errorf("idempotency record for serial %s: %v", record.Serial, err)
	}
	// The policy is asked again, so a replay is refused to a caller the
	// policy no longer allows.
	csr, err := pemhelper.FromPemToCertificateRequest(csrPem)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCsr, err)
	}
	kind := KindLeaf
	if certificate.IsCA {
		kind = KindCa
	}
	if _, err := oneCa.askSign(ctx, input, csr, kind, certificate.NotAfter, metadata); err != nil {
		return nil, err
	}
	oneCa.logger.InfoContext(ctx, "answered a repeated sign request with the certificate it produced", "serial", record.Serial)
	return pemhelper.ToPem(certificate)
}

// idempotencyRequestDigest identifies a sign request: the CSR as encoded, the
// notAfter it asked for and its metadata. Each part is length-prefixed, so no
// two different requests share an encoding.
func idempotencyRequestDigest(csrDer []byte, notAfter time.Time, metadata Metadata) string {
	digest := sha256.New()
	writePart := func(part []byte) {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		digest.Write(length[:])
		digest.Write(part)
	}
	writePart(csrDer)
	writePart([]byte(notAfter.UTC().Format(time.RFC3339Nano)))
	writePart(metadata.canonical())
	return hex.EncodeToString(digest.Sum(nil))
}

// readIdempotencyRecord reads a record, treating an expired one as absent.
func readIdempotencyRecord(filename string, now time.Time) (idempotencyRecord, bool, error) {
	content, err := os.ReadFile(filename)
	if err != nil {
		if os.IsNotExist(err) {
			return idempotencyRecord{}, false, nil
		}
		return idempotencyRecord{}, false, err
	}
	var record idempotencyRecord
	if err := strict.JSON(content, &record); err != nil {
		return idempotencyRecord{}, false, fmt.Errorf("idempotency record %s: %w", filename, err)
	}
	if !record.ExpiresAt.After(now) {
		return idempotencyRecord{}, false, nil
	}
	return record, true, nil
}

func writeIdempotencyRecord(filename string, record idempotencyRecord) error {
	content, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return atomicWriteFile(filename, content, os.FileMode(0o600))
}

// PruneIdempotencyRecords deletes the records whose window has passed, and
// any file in the directory that is not a readable record.
func (oneCa *OneCaType) PruneIdempotencyRecords(now time.Time) error {
	entries, err := os.ReadDir(oneCa.idempotencyDir)
	if err != nil {
		return err
	}
	allErrors := []error{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		filename := filepath.Join(oneCa.idempotencyDir, entry.Name())
		if _, found, err := readIdempotencyRecord(filename, now); err == nil && found {
			continue
		}
		if err := os.Remove(filename); err != nil && !os.IsNotExist(err) {
			allErrors = append(allErrors, err)
		}
	}
	return errors.Join(allErrors...)
}
