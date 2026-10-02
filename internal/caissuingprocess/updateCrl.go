package caissuingprocess

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
	"sort"
	"time"

	"github.com/tomaluca95/simple-ca/strict"
	"gopkg.in/yaml.v3"
)

// ErrInvalidCrlIndex reports an index file the CA cannot read as the single
// sequence of entries it writes: a second document, content after the first,
// or an entry that never says when its revocation stops mattering.
var ErrInvalidCrlIndex = errors.New("invalid CRL index")

// oneRevokedCertInfoType is one entry of the revocation index, crl.yml, the
// one record of what this CA revoked: a serial, when it was revoked, and when
// the revocation stops mattering. The last keeps the published CRL from growing
// forever: a verifier rejects an expired certificate on its own, so once the
// certificate can no longer be valid its entry only makes the CRL bigger. The
// entry stays in the index.
type oneRevokedCertInfoType struct {
	SerialNumber        *big.Int `yaml:"serial_number"`
	RevocationTime      int64    `yaml:"revocation_time"`
	RevocationExpiresAt int64    `yaml:"revocation_expires_at"`
	// Reason is the revocation reason by name; absent means unspecified.
	Reason string `yaml:"reason,omitempty"`
}

// oneRevocationRequest is a serial this CA revokes now, with the instant after
// which the entry no longer matters: the earlier of the certificate's own
// notAfter and the CA's, which in practice is the certificate's, because
// issuance already caps a certificate's notAfter at its CA's.
type oneRevocationRequest struct {
	SerialNumber *big.Int
	ExpiresAt    time.Time
	Reason       RevocationReason
}

// readCrlIndex reads crl.yml as exactly the one document the tool writes, and
// nothing after it. A plain yaml.Unmarshal reads only the first document and
// silently ignores whatever follows: an entry appended under the empty index
// parsed as nothing, the index was rewritten without it, and a revocation the
// operator had made vanished with no error anywhere. strict.YAML turns that
// into a refusal that names the file.
func readCrlIndex(crlIndexFilename string) ([]oneRevokedCertInfoType, error) {
	crlIndexContent, err := os.ReadFile(crlIndexFilename)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	if len(bytes.TrimSpace(crlIndexContent)) == 0 {
		// An empty file is an empty index, not a malformed one.
		return nil, nil
	}
	var revokedCertsInfo []oneRevokedCertInfoType
	if err := strict.YAML(crlIndexContent, &revokedCertsInfo); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidCrlIndex, crlIndexFilename, err)
	}
	return revokedCertsInfo, nil
}

// updateCrl adds addRevocations to the index and publishes the CRL. The CRL
// and the index are rewritten only when something changed -- a revocation was
// added, an expired one left the CRL, the published CRL is missing, damaged or not
// this CA's -- or when the published CRL has less than half of crl_ttl left,
// so an idle CA does not produce a new CRL, and a commit, on every refresh.
func updateCrl(
	crlIndexFilename string,
	caFilenameCrl string,
	crlTtl time.Duration,
	clockSkew time.Duration,
	caCertificate *x509.Certificate,
	caPrivateKey crypto.Signer,
	addRevocations []oneRevocationRequest,
) error {
	crlList, newCrlIndexContent, err := nextCrlIndex(crlIndexFilename, crlTtl, clockSkew, caCertificate, addRevocations)
	if err != nil {
		return err
	}

	now := time.Now()
	if len(addRevocations) == 0 && publishedCrlIsCurrent(caFilenameCrl, caCertificate, crlList, now, crlTtl) {
		previousIndexContent, err := os.ReadFile(crlIndexFilename)
		if err == nil && bytes.Equal(previousIndexContent, newCrlIndexContent) {
			return nil
		}
	}

	crlTemplate := &x509.RevocationList{
		NextUpdate:                now.Add(crlTtl),
		ThisUpdate:                now.Add(-clockSkew),
		RevokedCertificateEntries: crlList,
		Number:                    nextCrlNumber(caFilenameCrl, now, caCertificate),
	}

	crlBytes, err := x509.CreateRevocationList(
		rand.Reader,
		crlTemplate,
		caCertificate,
		caPrivateKey,
	)
	if err != nil {
		return err
	}
	pemBlockBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "X509 CRL",
		Bytes: crlBytes,
	})

	// The published CRL is written before the index, so the index only ever
	// records a revocation the CA has already issued a CRL for, and an entry
	// the validation above rejects leaves the index exactly as it was.
	if err := atomicWriteFile(caFilenameCrl, pemBlockBytes, os.FileMode(0o644)); err != nil {
		return err
	}
	return atomicWriteFile(crlIndexFilename, newCrlIndexContent, os.FileMode(0o644))
}

// publishedCrlIsCurrent reports whether the CRL on disk is this CA's, lists
// exactly entries, and has at least half of crlTtl left before its nextUpdate.
func publishedCrlIsCurrent(
	caFilenameCrl string,
	caCertificate *x509.Certificate,
	entries []x509.RevocationListEntry,
	now time.Time,
	crlTtl time.Duration,
) bool {
	published, ok := readPublishedCrl(caFilenameCrl, caCertificate)
	if !ok || published.NextUpdate.Sub(now) < crlTtl/2 {
		return false
	}
	if len(published.RevokedCertificateEntries) != len(entries) {
		return false
	}
	for i, entry := range entries {
		publishedEntry := published.RevokedCertificateEntries[i]
		// A CRL carries whole seconds, the index milliseconds.
		if publishedEntry.SerialNumber.Cmp(entry.SerialNumber) != 0 ||
			!publishedEntry.RevocationTime.Equal(entry.RevocationTime.UTC().Truncate(time.Second)) ||
			publishedEntry.ReasonCode != entry.ReasonCode {
			return false
		}
	}
	return true
}

// readPublishedCrl reads the CRL this CA last published, if it is one: a
// missing, unparseable or foreign file (one this CA's key did not sign, or
// that names another issuer) is reported as absent.
func readPublishedCrl(caFilenameCrl string, caCertificate *x509.Certificate) (*x509.RevocationList, bool) {
	content, err := os.ReadFile(caFilenameCrl)
	if err != nil {
		return nil, false
	}
	block, _ := pem.Decode(content)
	if block == nil || block.Type != "X509 CRL" {
		return nil, false
	}
	published, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, false
	}
	if !bytes.Equal(published.RawIssuer, caCertificate.RawSubject) {
		return nil, false
	}
	if err := published.CheckSignatureFrom(caCertificate); err != nil {
		return nil, false
	}
	return published, true
}

// maxCrlNumberBits keeps a CRL number within the 20 octets RFC 5280 allows.
const maxCrlNumberBits = 159

// nextCrlNumber returns a CRL number greater than the one in the CRL this CA
// last published, so the sequence rises even if the clock steps back. It is
// the current time in milliseconds unless the previous number is already at
// or past it. The previous CRL is read best-effort: a missing, unparseable or
// foreign file (one this CA's key did not sign) is ignored, so a damaged
// ca.crl.pem never stops the CA from replacing it.
func nextCrlNumber(caFilenameCrl string, now time.Time, caCertificate *x509.Certificate) *big.Int {
	number := big.NewInt(now.UnixMilli())
	previous, ok := previousCrlNumber(caFilenameCrl, caCertificate)
	if !ok || previous.Cmp(number) < 0 {
		return number
	}
	next := new(big.Int).Add(previous, big.NewInt(1))
	if next.BitLen() > maxCrlNumberBits {
		return number
	}
	return next
}

func previousCrlNumber(caFilenameCrl string, caCertificate *x509.Certificate) (*big.Int, bool) {
	previous, ok := readPublishedCrl(caFilenameCrl, caCertificate)
	if !ok || previous.Number == nil {
		return nil, false
	}
	return previous.Number, true
}

// nextCrlIndex merges addRevocations into the index, checks every entry, and
// returns the CRL entries, the ones still worth publishing, and the new index content.
func nextCrlIndex(
	crlIndexFilename string,
	crlTtl time.Duration,
	clockSkew time.Duration,
	caCertificate *x509.Certificate,
	addRevocations []oneRevocationRequest,
) ([]x509.RevocationListEntry, []byte, error) {
	crlList := []x509.RevocationListEntry{}
	revokedCertsInfo, err := readCrlIndex(crlIndexFilename)
	if err != nil {
		return nil, nil, err
	}

	nowMillis := time.Now().UnixMilli()
	for _, revocation := range addRevocations {
		reasonName := ""
		if revocation.Reason != ReasonUnspecified {
			reasonName = revocation.Reason.String()
		}
		revokedCertsInfo = append(revokedCertsInfo, oneRevokedCertInfoType{
			SerialNumber:        revocation.SerialNumber,
			RevocationTime:      nowMillis,
			RevocationExpiresAt: revocation.ExpiresAt.UTC().UnixMilli(),
			Reason:              reasonName,
		})
	}

	// Every entry is checked before anything is sorted, written or signed,
	// so a hand-edited entry cannot reach a comparison it does not survive
	// and cannot be written back before it is refused.
	//
	// The index is a file in the data directory and entries reach it
	// without going through the revoking paths, so it is checked on the way
	// into the CRL rather than on the way in: a serial added by hand cannot
	// be this CA's own, or this CA would publish a CRL revoking itself and
	// keep serving the certificate. Other serials are left alone: an entry
	// naming a serial this CA never issued matches no certificate, so it
	// cannot mislead anyone into distrusting one.
	for _, revokedCertInfo := range revokedCertsInfo {
		if err := checkCrlIndexEntry(revokedCertInfo, caCertificate, crlIndexFilename); err != nil {
			return nil, nil, err
		}
	}

	sort.Slice(revokedCertsInfo, func(i, j int) bool {
		if cmpResult := revokedCertsInfo[i].SerialNumber.Cmp(revokedCertsInfo[j].SerialNumber); cmpResult != 0 {
			return cmpResult < 0
		}
		return revokedCertsInfo[i].RevocationTime < revokedCertsInfo[j].RevocationTime
	})
	// One entry per serial: the earliest revocation.
	revokedCertsInfo = slices.CompactFunc(revokedCertsInfo, func(a, b oneRevokedCertInfoType) bool {
		return a.SerialNumber.Cmp(b.SerialNumber) == 0
	})

	// The index keeps every revocation for good. The CRL lists one until the
	// certificate it names can no longer be valid, but RFC 5280 §3.3 keeps it
	// there until one regularly scheduled CRL issued beyond that validity
	// carries it: a CRL whose thisUpdate (backdated by clock_skew) is past the
	// expiry is published at the latest one crl_ttl later.
	for _, revokedCertInfo := range revokedCertsInfo {
		if revokedCertInfo.RevocationExpiresAt+clockSkew.Milliseconds()+crlTtl.Milliseconds() < nowMillis {
			continue
		}
		// Validated above.
		reason, _ := ParseRevocationReason(revokedCertInfo.Reason)
		crlList = append(crlList, x509.RevocationListEntry{
			SerialNumber:   revokedCertInfo.SerialNumber,
			RevocationTime: time.UnixMilli(revokedCertInfo.RevocationTime),
			ReasonCode:     int(reason),
		})
	}

	commentPrefixToIndex := []byte(`# - serial_number: "1"
#   revocation_time: 1714575000000 # unix time millis
#   revocation_expires_at: 1727200000000 # unix time millis
#   reason: key_compromise # optional, unspecified when absent
`)
	newCrlIndexYamlContent, err := yaml.Marshal(revokedCertsInfo)
	if err != nil {
		return nil, nil, err
	}
	return crlList, append(commentPrefixToIndex, newCrlIndexYamlContent...), nil
}

func checkCrlIndexEntry(revokedCertInfo oneRevokedCertInfoType, caCertificate *x509.Certificate, crlIndexFilename string) error {
	if revokedCertInfo.SerialNumber == nil {
		return fmt.Errorf("%w: an entry in %s has no serial number", ErrCannotRevokeCaCertificate, crlIndexFilename)
	}
	if revokedCertInfo.SerialNumber.Cmp(caCertificate.SerialNumber) == 0 {
		return fmt.Errorf(
			"%w: serial %s in %s is the CA certificate itself",
			ErrCannotRevokeCaCertificate,
			caCertificate.SerialNumber.String(),
			crlIndexFilename,
		)
	}
	// An entry an operator wrote has to say when it stops mattering:
	// only the operator knows, and refusing it by name is better than
	// guessing, dropping it, or keeping it forever.
	if revokedCertInfo.RevocationExpiresAt == 0 {
		return fmt.Errorf(
			"%w: serial %s in %s has no revocation_expires_at",
			ErrInvalidCrlIndex,
			revokedCertInfo.SerialNumber.String(),
			crlIndexFilename,
		)
	}
	if _, err := ParseRevocationReason(revokedCertInfo.Reason); err != nil {
		return fmt.Errorf(
			"%w: serial %s in %s: %w",
			ErrInvalidCrlIndex,
			revokedCertInfo.SerialNumber.String(),
			crlIndexFilename,
			err,
		)
	}
	return nil
}
