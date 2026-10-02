package types

import (
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
)

// The names below are what a sign policy's key_usage and ext_key_usage use. Only usages a leaf may carry are listed: certSign and
// cRLSign belong to CA certificates, and anyExtendedKeyUsage defeats the point
// of naming a usage at all.
//
// keyUsageNames is indexed by bit position: bit i is x509.KeyUsage(1 << i), in
// the order of RFC 5280, section 4.2.1.3. An empty name is a bit a leaf never
// gets by name (keyCertSign, cRLSign).
var keyUsageNames = [...]string{
	"digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
	"key_agreement", "", "", "encipher_only", "decipher_only",
}

// extKeyUsageNames is indexed by Go's x509.ExtKeyUsage value. An empty name is
// a purpose not offered (any, and the IPsec purposes RFC 4945 retired).
var extKeyUsageNames = [...]string{
	"", "server_auth", "client_auth", "code_signing", "email_protection",
	"", "", "", "time_stamping", "ocsp_signing",
}

// usageIndex is the position of name in names, or an error naming the valid
// names when it is not there.
func usageIndex(names []string, kind, name string) (int, error) {
	if name != "" {
		if position := slices.Index(names, name); position >= 0 {
			return position, nil
		}
	}
	valid := slices.DeleteFunc(slices.Clone(names), func(candidate string) bool { return candidate == "" })
	return 0, fmt.Errorf("%s %q is not one of %s", kind, name, strings.Join(valid, ", "))
}

// ParseKeyUsages turns key usage names into the keyUsage bits they stand for.
// An empty list is zero.
func ParseKeyUsages(names []string) (x509.KeyUsage, error) {
	var keyUsage x509.KeyUsage
	for _, name := range names {
		position, err := usageIndex(keyUsageNames[:], "key usage", name)
		if err != nil {
			return 0, err
		}
		keyUsage |= x509.KeyUsage(1) << position
	}
	return keyUsage, nil
}

// ParseExtKeyUsages turns extended key usage names into their x509 values, in
// the order given, without duplicates.
func ParseExtKeyUsages(names []string) ([]x509.ExtKeyUsage, error) {
	extKeyUsages := []x509.ExtKeyUsage{}
	for _, name := range names {
		position, err := usageIndex(extKeyUsageNames[:], "extended key usage", name)
		if err != nil {
			return nil, err
		}
		usage := x509.ExtKeyUsage(position)
		if !slices.Contains(extKeyUsages, usage) {
			extKeyUsages = append(extKeyUsages, usage)
		}
	}
	return extKeyUsages, nil
}
