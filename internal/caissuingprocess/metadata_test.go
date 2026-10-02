package caissuingprocess_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5"
	"github.com/tomaluca95/simple-ca/internal/caissuingprocess"
)

func TestMetadataValidate(t *testing.T) {
	many := caissuingprocess.Metadata{}
	for index := range caissuingprocess.MaxMetadataEntries {
		many["k"+strconv.Itoa(index)] = "v"
	}
	tooMany := caissuingprocess.Metadata{"extra": "v"}
	for key, value := range many {
		tooMany[key] = value
	}
	// Four values of 1000 bytes and one of 92 fit the per-value bound but
	// not the total: 4*(1+1000) + (1+92) = 4097.
	tooBig := caissuingprocess.Metadata{"e": strings.Repeat("v", 92)}
	for _, key := range []string{"a", "b", "c", "d"} {
		tooBig[key] = strings.Repeat("v", 1000)
	}
	justFits := caissuingprocess.Metadata{"e": strings.Repeat("v", 91)}
	for _, key := range []string{"a", "b", "c", "d"} {
		justFits[key] = strings.Repeat("v", 1000)
	}

	valid := map[string]caissuingprocess.Metadata{
		"nil":                     nil,
		"empty":                   {},
		"every key character":     {"a0_.-z9": "x"},
		"a digit first":           {"9a": "x"},
		"an empty value":          {"a": ""},
		"the longest key":         {strings.Repeat("k", caissuingprocess.MaxMetadataKeyLength): "x"},
		"the longest value":       {"a": strings.Repeat("v", caissuingprocess.MaxMetadataValueLength)},
		"the most entries":        many,
		"exactly the total bound": justFits,
		"unicode text":            {"a": "città — ✓"},
		"a url":                   {"acme_order": "https://acme.example/acme/order/abc?x=1#y"},
	}
	for name, metadata := range valid {
		if err := metadata.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	invalid := map[string]caissuingprocess.Metadata{
		"an empty key":     {"": "x"},
		"an uppercase key": {"A": "x"},
		"a leading dash":   {"-a": "x"},
		"a leading dot":    {".a": "x"},
		"a leading _":      {"_a": "x"},
		"a space in a key": {"a b": "x"},
		"a slash in a key": {"a/b": "x"},
		"a non-ascii key":  {"città": "x"},
		"a key too long":   {strings.Repeat("k", caissuingprocess.MaxMetadataKeyLength+1): "x"},
		"a value too long": {"a": strings.Repeat("v", caissuingprocess.MaxMetadataValueLength+1)},
		"a newline":        {"a": "x\ny"},
		"a tab":            {"a": "x\ty"},
		"a NUL":            {"a": "x\x00y"},
		"a DEL":            {"a": "x\x7fy"},
		"a C1 control":     {"a": "x\u0085y"},
		"a line separator": {"a": "x\u2028y"},
		"invalid utf-8":    {"a": "x\xffy"},
		"too many entries": tooMany,
		"too many bytes":   tooBig,
	}
	for name, metadata := range invalid {
		if err := metadata.Validate(); !errors.Is(err, caissuingprocess.ErrInvalidMetadata) {
			t.Errorf("%s: %v, want ErrInvalidMetadata", name, err)
		}
	}
}

func TestMetadataUnmarshalJSON(t *testing.T) {
	many := []string{}
	for index := range caissuingprocess.MaxMetadataEntries + 1 {
		many = append(many, `"k`+strconv.Itoa(index)+`": "v"`)
	}
	for name, content := range map[string]string{
		"not an object":    `["a"]`,
		"a string":         `"a"`,
		"a number value":   `{"a": 1}`,
		"a null value":     `{"a": null}`,
		"a nested value":   `{"a": {"b": "c"}}`,
		"a repeated key":   `{"a": "1", "a": "2"}`,
		"too many entries": `{` + strings.Join(many, ",") + `}`,
		"an invalid key":   `{"A": "1"}`,
	} {
		var metadata caissuingprocess.Metadata
		if err := json.Unmarshal([]byte(content), &metadata); !errors.Is(err, caissuingprocess.ErrInvalidMetadata) {
			t.Errorf("%s: %v, want ErrInvalidMetadata", name, err)
		}
	}
	for content, want := range map[string]int{`null`: 0, `{}`: 0, `{"a-b_c.d9": "", "b": "x"}`: 2} {
		var metadata caissuingprocess.Metadata
		if err := json.Unmarshal([]byte(content), &metadata); err != nil || len(metadata) != want {
			t.Errorf("%s: %v %v", content, metadata, err)
		}
	}
}

func TestStoredRecordsAreReadStrictly(t *testing.T) {
	dataDirectory := t.TempDir()
	all := loadHierarchy(t, dataDirectory)
	oneCa := all["generic"]
	csrPem := leafCsrPem(t, "www.example.net")
	pemBytes, err := oneCa.SignCsrPem(context.Background(), nil, new("order-1"), csrPem, soon(), caissuingprocess.Metadata{"a": "1"})
	if err != nil {
		t.Fatal(err)
	}
	leaf := certificatesFromPem(t, pemBytes)[0]
	crtDir := filepath.Join(dataDirectory, "generic", "data", "crt")
	if err := os.WriteFile(filepath.Join(crtDir, leaf.SerialNumber.String()+".metadata.json"), []byte(`{"a": "1"}{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := oneCa.ReadCertificateRecord(context.Background(), nil, leaf.SerialNumber); err == nil {
		t.Error("a metadata file with trailing data must be refused")
	}
	records, err := filepath.Glob(filepath.Join(dataDirectory, "generic", "data", "idempotency", "*.json"))
	if err != nil || len(records) != 1 {
		t.Fatalf("idempotency records %v: %v", records, err)
	}
	content, err := os.ReadFile(records[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(records[0], append(content[:len(content)-1], []byte(`, "extra": 1}`)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := oneCa.SignCsrPem(context.Background(), nil, new("order-1"), csrPem, soon(), caissuingprocess.Metadata{"a": "1"}); err == nil {
		t.Error("an idempotency record with an unknown field must be refused")
	}
}

func TestMetadataIsStoredBesideTheCertificateAndCommitted(t *testing.T) {
	dataDirectory := t.TempDir()
	policy, asked := recordingPolicy(t)
	all := loadHierarchyWithPolicy(t, dataDirectory, policy)
	oneCa := all["generic"]
	metadata := caissuingprocess.Metadata{"ticket": "OPS-1", "owner": "web"}

	_, err := oneCa.SignCsrPem(
		context.Background(),
		nil,
		nil,
		leafCsrPem(t, "www.example.net"),
		soon(),
		caissuingprocess.Metadata{"Bad": "x"},
	)
	if calls := len(asked.decisions(caissuingprocess.ActionSign)); !errors.Is(err, caissuingprocess.ErrInvalidMetadata) || calls != 0 {
		t.Fatalf("invalid metadata must be refused before the policy: %v (asked %d times)", err, calls)
	}

	pemBytes, err := oneCa.SignCsrPem(context.Background(), nil, nil, leafCsrPem(t, "www.example.net"), soon(), metadata)
	if err != nil {
		t.Fatal(err)
	}
	leaf := certificatesFromPem(t, pemBytes)[0]
	serial := leaf.SerialNumber.String()
	for _, extension := range leaf.Extensions {
		if strings.Contains(string(extension.Value), "OPS-1") {
			t.Fatal("metadata must not be written into the certificate")
		}
	}

	dataPath := filepath.Join(dataDirectory, "generic", "data")
	stored, err := os.ReadFile(filepath.Join(dataPath, "crt", serial+".metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(stored) != `{"owner":"web","ticket":"OPS-1"}` {
		t.Errorf("stored metadata = %s", stored)
	}

	repo, err := git.PlainOpen(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	head, err := repo.Head()
	if err != nil {
		t.Fatal(err)
	}
	commit, err := repo.CommitObject(head.Hash())
	if err != nil {
		t.Fatal(err)
	}
	file, err := commit.File("crt/" + serial + ".metadata.json")
	if err != nil {
		t.Fatalf("the issuance commit must hold the metadata file: %v", err)
	}
	if content, _ := file.Contents(); content != string(stored) {
		t.Errorf("committed metadata = %s", content)
	}
	if _, err := commit.File("crt/" + serial + ".crt.pem"); err != nil {
		t.Errorf("the issuance commit must hold the certificate: %v", err)
	}
	if !strings.Contains(commit.Message, `"ticket": "OPS-1"`) {
		t.Errorf("the commit message must carry the metadata: %s", commit.Message)
	}

	record, err := oneCa.ReadCertificateRecord(
		context.Background(),
		nil,
		leaf.SerialNumber,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !record.Certificate.Equal(leaf) || record.Metadata["ticket"] != "OPS-1" || asked.decisions(caissuingprocess.ActionRead)[0]["metadata"].(map[string]any)["owner"] != "web" || record.Revoked {
		t.Errorf("record = %+v", record)
	}

	// Without metadata nothing is written and the record reads as empty.
	plain, err := oneCa.SignCsrPem(context.Background(), nil, nil, leafCsrPem(t, "www.example.net"), soon(), nil)
	if err != nil {
		t.Fatal(err)
	}
	plainLeaf := certificatesFromPem(t, plain)[0]
	if _, err := os.Stat(filepath.Join(dataPath, "crt", plainLeaf.SerialNumber.String()+".metadata.json")); !os.IsNotExist(err) {
		t.Errorf("no metadata file is written for empty metadata: %v", err)
	}
	record, err = oneCa.ReadCertificateRecord(context.Background(), nil, plainLeaf.SerialNumber)
	if err != nil || record.Metadata == nil || len(record.Metadata) != 0 {
		t.Errorf("record without metadata = %+v, %v", record, err)
	}
}

func TestReadingAnUnknownSerialSkipsThePolicy(t *testing.T) {
	policy, asked := recordingPolicy(t)
	all := loadHierarchyWithPolicy(t, t.TempDir(), policy)
	oneCa := all["generic"]
	pemBytes, err := oneCa.SignCsrPem(context.Background(), nil, nil, leafCsrPem(t, "www.example.net"), soon(), nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf := certificatesFromPem(t, pemBytes)[0]

	unknown := leaf.SerialNumber
	unknown.Add(unknown, unknown)
	if _, err := oneCa.ReadCertificateRecord(
		context.Background(),
		nil,
		unknown,
	); !errors.Is(err, caissuingprocess.ErrUnknownSerial) || len(asked.decisions(caissuingprocess.ActionRead)) != 0 {
		t.Errorf("unknown serial: %v (policy asked %v)", err, asked.decisions(caissuingprocess.ActionRead))
	}
}

func TestIdempotentSigningComparesTheMetadata(t *testing.T) {
	all := loadHierarchy(t, t.TempDir())
	oneCa := all["generic"]
	csrPem := leafCsrPem(t, "www.example.net")
	expiry := soon()

	first, err := oneCa.SignCsrPem(context.Background(), nil, new("order-1"), csrPem, expiry, caissuingprocess.Metadata{"a": "1"})
	if err != nil {
		t.Fatal(err)
	}
	replay, err := oneCa.SignCsrPem(context.Background(), nil, new("order-1"), csrPem, expiry, caissuingprocess.Metadata{"a": "1"})
	if err != nil || string(replay) != string(first) {
		t.Fatalf("a replay with the same metadata must answer the same bundle: %v", err)
	}
	for name, metadata := range map[string]caissuingprocess.Metadata{
		"another value": {"a": "2"},
		"an extra key":  {"a": "1", "b": "1"},
		"none":          nil,
	} {
		if _, err := oneCa.SignCsrPem(context.Background(), nil, new("order-1"), csrPem, expiry, metadata); !errors.Is(err, caissuingprocess.ErrIdempotencyKeyReused) {
			t.Errorf("%s: %v, want ErrIdempotencyKeyReused", name, err)
		}
	}
	// nil and empty metadata are the same request.
	empty, err := oneCa.SignCsrPem(context.Background(), nil, new("order-2"), csrPem, expiry, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := oneCa.SignCsrPem(context.Background(), nil, new("order-2"), csrPem, expiry, caissuingprocess.Metadata{}); err != nil || string(again) != string(empty) {
		t.Errorf("empty metadata must replay nil metadata: %v", err)
	}
	if _, err := oneCa.SignCsrPem(context.Background(), nil, new("order-3"), csrPem, expiry, caissuingprocess.Metadata{"A": "1"}); !errors.Is(err, caissuingprocess.ErrInvalidMetadata) {
		t.Errorf("invalid metadata: %v", err)
	}
}
