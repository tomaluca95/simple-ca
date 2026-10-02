package x509view

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"testing"
)

// FuzzExtensionValue feeds arbitrary bytes to every decoder: the view never
// panics, always marshals, and a value that does not decode is flagged
// malformed rather than shown half-decoded.
func FuzzExtensionValue(f *testing.F) {
	f.Add([]byte{0x30, 0x03, 0x01, 0x01, 0xff})
	f.Add([]byte{0x30, 0x06, 0x82, 0x04, 'a', '.', 'b', 'c'})
	f.Add([]byte{0x03, 0x02, 0x07, 0x80})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, value []byte) {
		for oidText := range decoders {
			var id asn1.ObjectIdentifier
			for _, part := range splitOID(oidText) {
				id = append(id, part)
			}
			views := extensions([]pkix.Extension{{Id: id, Value: value}})
			if len(views) != 1 {
				t.Fatalf("%s: %d views", oidText, len(views))
			}
			if views[0].Malformed && views[0].Value != nil {
				t.Fatalf("%s: a malformed extension carries a value", oidText)
			}
			if _, err := json.Marshal(views); err != nil {
				t.Fatalf("%s: %v", oidText, err)
			}
		}
	})
}

func splitOID(text string) []int {
	parts := []int{0}
	for _, c := range text {
		if c == '.' {
			parts = append(parts, 0)
			continue
		}
		parts[len(parts)-1] = parts[len(parts)-1]*10 + int(c-'0')
	}
	return parts
}
