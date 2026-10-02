//go:build unix

package caissuingprocess

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tomaluca95/simple-ca/internal/types"
)

func TestPrivateKeyRefusesWorldReadableMode(t *testing.T) {
	logger := slog.Default()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "ca.key.pem")

	if _, err := loadOrCreateKey(logger, keyPath, types.KeyConfigType{Type: "rsa", Size: 2048}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := loadOrCreateKey(logger, keyPath, types.KeyConfigType{Type: "rsa", Size: 2048})
	if err == nil {
		t.Fatal("expected refusal of a world-readable private key")
	}
	if !strings.Contains(err.Error(), "group/other access") {
		t.Fatalf("unexpected error: %v", err)
	}
}
