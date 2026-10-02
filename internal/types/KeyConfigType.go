package types

import (
	"crypto/elliptic"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// MinRsaKeyBits is the smallest RSA key a CA may have. NIST SP 800-57 part 1
// rev. 5 places anything below 2048 bits at 112 bits of security or less.
const MinRsaKeyBits = 2048

// MaxRsaKeyBits is the largest RSA key a CA may ask for. Generation time grows
// steeply with the size and happens at startup, so a typo with one digit too
// many would hang the start for hours.
const MaxRsaKeyBits = 8192

// EllipticCurves are the curves a CA key may be on: the ones NIST SP 800-186
// approves. P-224 is left out on purpose: at 112 bits it is the weakest curve
// Go still signs with.
var EllipticCurves = map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}

// KeyConfigType is the key of a CA: type rsa with a size in bits, or type
// ecdsa with a curve. The key on disk must be exactly this one.
type KeyConfigType struct {
	Type  string `yaml:"type"`
	Size  int    `yaml:"size,omitempty"`
	Curve string `yaml:"curve,omitempty"`
}

func (keyConfig KeyConfigType) validate() []error {
	_, approvedCurve := EllipticCurves[keyConfig.Curve]
	switch {
	case keyConfig.Type == "rsa" && (keyConfig.Curve != "" || keyConfig.Size < MinRsaKeyBits || keyConfig.Size > MaxRsaKeyBits):
		return []error{fmt.Errorf("%w: key_config of type rsa needs a size between %d and %d and no curve", ErrInvalidConfig, MinRsaKeyBits, MaxRsaKeyBits)}
	case keyConfig.Type == "ecdsa" && (keyConfig.Size != 0 || !approvedCurve):
		return []error{fmt.Errorf("%w: %w: key_config of type ecdsa needs a curve among %s and no size",
			ErrInvalidConfig, ErrInvalidCurve, strings.Join(slices.Sorted(maps.Keys(EllipticCurves)), ", "))}
	case keyConfig.Type != "rsa" && keyConfig.Type != "ecdsa":
		return []error{fmt.Errorf("%w: %w: key_config.type %q is not one of rsa, ecdsa", ErrInvalidConfig, ErrInvalidKeyType, keyConfig.Type)}
	}
	return nil
}
