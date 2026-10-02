package caissuingprocess

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"

	"github.com/tomaluca95/simple-ca/internal/pemhelper"
	"github.com/tomaluca95/simple-ca/internal/types"
)

// loadOrCreateKey reads the CA key from filename, generating it first when the
// file does not exist, and refuses a key that is not exactly the one keyConfig
// describes. keyConfig is validated, so a matching key is never a weak one.
func loadOrCreateKey(logger *slog.Logger, filename string, keyConfig types.KeyConfigType) (crypto.Signer, error) {
	if _, err := os.Stat(filename); errors.Is(err, fs.ErrNotExist) {
		logger.DebugContext(context.Background(), "generating new CA private key", "filename", filename)
		pemBytes, err := generateKeyPem(keyConfig)
		if err != nil {
			return nil, err
		}
		if err := atomicWritePrivateKeyFile(filename, pemBytes); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err := ensurePrivateKeyFilePermissions(filename); err != nil {
		return nil, err
	}
	content, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	key, err := pemhelper.FromPemToPrivateKey(content)
	if err != nil {
		return nil, fmt.Errorf("CA key %s: %w", filename, err)
	}
	if found := keyConfigOf(key); found != keyConfig {
		return nil, fmt.Errorf("CA key %s: %w: found %+v, configured %+v", filename, types.ErrKeyDoesNotMatchConfig, found, keyConfig)
	}
	return key.(crypto.Signer), nil
}

func generateKeyPem(keyConfig types.KeyConfigType) ([]byte, error) {
	var key any
	var err error
	if keyConfig.Type == "rsa" {
		key, err = rsa.GenerateKey(rand.Reader, keyConfig.Size)
	} else {
		key, err = ecdsa.GenerateKey(types.EllipticCurves[keyConfig.Curve], rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	return pemhelper.ToPem(key)
}

// keyConfigOf describes a key the way key_config does, so the two compare.
func keyConfigOf(key any) types.KeyConfigType {
	switch key := key.(type) {
	case *rsa.PrivateKey:
		return types.KeyConfigType{Type: "rsa", Size: key.N.BitLen()}
	case *ecdsa.PrivateKey:
		return types.KeyConfigType{Type: "ecdsa", Curve: key.Curve.Params().Name}
	}
	return types.KeyConfigType{Type: fmt.Sprintf("%T", key)}
}
