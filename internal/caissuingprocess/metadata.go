package caissuingprocess

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"unicode/utf8"

	"github.com/tomaluca95/simple-ca/strict"
)

// Metadata is a set of string key/value pairs a caller attaches to a sign
// request. The CA gives it no meaning: it is shown to the sign policy, stored
// next to the issued certificate, never written into the certificate, and
// served back with it. What a key means is up to the caller and its policy.
type Metadata map[string]string

const (
	// MaxMetadataKeyLength bounds a key, MaxMetadataValueLength a value (in
	// bytes), MaxMetadataEntries the number of pairs and MaxMetadataBytes the
	// sum of every key and value.
	MaxMetadataKeyLength   = 64
	MaxMetadataValueLength = 1024
	MaxMetadataEntries     = 16
	MaxMetadataBytes       = 4096

	// metadataFileSuffix names the file stored beside crt/<serial>.crt.pem.
	metadataFileSuffix = ".metadata.json"
)

var ErrInvalidMetadata = errors.New("invalid metadata")

// Validate checks the bounds and the alphabet: a key is 1 to
// MaxMetadataKeyLength characters of [a-z0-9_.-] starting with a letter or a
// digit; a value is valid UTF-8 of at most MaxMetadataValueLength bytes with
// no control character. Empty values are allowed; a policy that needs a value
// checks for it.
func (metadata Metadata) Validate() error {
	if len(metadata) > MaxMetadataEntries {
		return fmt.Errorf("%w: %d entries, at most %d", ErrInvalidMetadata, len(metadata), MaxMetadataEntries)
	}
	total := 0
	for _, key := range slices.Sorted(maps.Keys(metadata)) {
		value := metadata[key]
		if !validMetadataKey(key) {
			return fmt.Errorf("%w: key %q must be 1 to %d characters of [a-z0-9_.-], starting with a letter or a digit", ErrInvalidMetadata, key, MaxMetadataKeyLength)
		}
		if len(value) > MaxMetadataValueLength {
			return fmt.Errorf("%w: the value of %q is %d bytes, at most %d", ErrInvalidMetadata, key, len(value), MaxMetadataValueLength)
		}
		if !validMetadataValue(value) {
			return fmt.Errorf("%w: the value of %q is not UTF-8 text without control characters", ErrInvalidMetadata, key)
		}
		total += len(key) + len(value)
	}
	if total > MaxMetadataBytes {
		return fmt.Errorf("%w: %d bytes of keys and values, at most %d", ErrInvalidMetadata, total, MaxMetadataBytes)
	}
	return nil
}

func validMetadataKey(key string) bool {
	if key == "" || len(key) > MaxMetadataKeyLength {
		return false
	}
	for position, character := range []byte(key) {
		switch {
		case character >= 'a' && character <= 'z', character >= '0' && character <= '9':
		case position > 0 && (character == '_' || character == '.' || character == '-'):
		default:
			return false
		}
	}
	return true
}

func validMetadataValue(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if character < 0x20 || (character >= 0x7f && character < 0xa0) || character == 0x2028 || character == 0x2029 {
			return false
		}
	}
	return true
}

// UnmarshalJSON reads one JSON object of strings whose keys appear once, then
// validates it; null is no metadata. encoding/json would keep the last of a
// repeated key, so the policy and the stored copy could disagree with what the
// caller meant.
func (metadata *Metadata) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	notAnObject := fmt.Errorf("%w: it must be a JSON object of strings", ErrInvalidMetadata)
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return notAnObject
	}
	parsed := Metadata{}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return notAnObject
		}
		var raw any
		if err := decoder.Decode(&raw); err != nil {
			return notAnObject
		}
		value, isString := raw.(string)
		if !isString {
			return fmt.Errorf("%w: the value of %q is not a string", ErrInvalidMetadata, key)
		}
		if _, repeated := parsed[key.(string)]; repeated {
			return fmt.Errorf("%w: key %q appears twice", ErrInvalidMetadata, key)
		}
		parsed[key.(string)] = value
		// Checked while reading, so an oversized object stops early.
		if len(parsed) > MaxMetadataEntries {
			return fmt.Errorf("%w: more than %d entries", ErrInvalidMetadata, MaxMetadataEntries)
		}
	}
	if err := parsed.Validate(); err != nil {
		return err
	}
	*metadata = parsed
	return nil
}

// canonical is the stored and digested form: a JSON object with the keys
// sorted, which is how encoding/json writes a map. Empty metadata is "{}".
func (metadata Metadata) canonical() []byte {
	if metadata == nil {
		metadata = Metadata{}
	}
	// A map of strings always marshals.
	content, _ := json.Marshal(map[string]string(metadata))
	return content
}

// policyValue is what a policy sees as input.metadata: always an object, so
// a policy can test keys without first testing for the field.
func (metadata Metadata) policyValue() map[string]string {
	if metadata == nil {
		return map[string]string{}
	}
	return maps.Clone(metadata)
}

func metadataFilename(issuedCertificatesDir, serial string) string {
	return filepath.Join(issuedCertificatesDir, serial+metadataFileSuffix)
}

// writeMetadataFile stores metadata beside the certificate it belongs to. It
// is written before the certificate, exclusively and atomically, so a crash
// leaves either both files, or a metadata file with no certificate (a serial
// that was never issued and is never reused), never a certificate whose
// metadata is missing. Nothing is written for empty metadata.
func writeMetadataFile(issuedCertificatesDir, serial string, metadata Metadata) error {
	if len(metadata) == 0 {
		return nil
	}
	return atomicWriteFileExclusive(metadataFilename(issuedCertificatesDir, serial), metadata.canonical(), os.FileMode(0o644))
}

// readMetadataFile reads the metadata stored for serial; none stored is empty
// metadata.
func readMetadataFile(issuedCertificatesDir, serial string) (Metadata, error) {
	content, err := os.ReadFile(metadataFilename(issuedCertificatesDir, serial))
	if err != nil {
		if os.IsNotExist(err) {
			return Metadata{}, nil
		}
		return nil, err
	}
	metadata := Metadata{}
	if err := strict.JSON(content, &metadata); err != nil {
		return nil, fmt.Errorf("metadata of %s: %w", serial, err)
	}
	return metadata, nil
}
