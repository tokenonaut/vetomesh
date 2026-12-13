package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/collector"
)

func TestStrictEnrollmentKeys(t *testing.T) {
	for _, raw := range []string{
		`[{"stream":{"TenantID":"a","TenantID":"b"}}]`,
		`[{"stream":{"tenantID":"a"}}]`,
		`[{"Stream":{}}]`,
		`[] []`,
	} {
		var peers []collector.Enrollment
		if decodeEnrollments([]byte(raw), &peers) == nil {
			t.Errorf("accepted ambiguous or malformed enrollment %s", raw)
		}
	}
}

func TestStrictReceiptEnrollmentAndProjectedFile(t *testing.T) {
	for _, invalid := range []string{
		`[{"destinationID":"a","destinationID":"b"}]`,
		`[{"DestinationID":"a"}]`,
		`[{"storeID":"a"}]`,
		`[{"stream":{"epoch":1}}]`,
		`[] []`,
	} {
		var readers []collector.ReceiptEnrollment
		if decodeEnrollments([]byte(invalid), &readers) == nil {
			t.Errorf("accepted ambiguous or malformed receipt enrollment %s", invalid)
		}
	}
	dir := t.TempDir()
	data := `[{"leafSHA256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","destinationID":"receiver","stream":{"TenantID":"tenant","ClusterUID":"cluster","NodeUID":"node","BootID":"boot","AgentInstanceID":"agent","Epoch":1}}]`
	if err := os.WriteFile(filepath.Join(dir, "snapshot"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	installed := filepath.Join(dir, "receipt-readers.json")
	if err := os.Symlink("snapshot", installed); err != nil {
		t.Fatal(err)
	}
	raw, err := readEnrollmentFile(installed, true)
	if err != nil {
		t.Fatal(err)
	}
	var readers []collector.ReceiptEnrollment
	if err := decodeEnrollments(raw, &readers); err != nil || len(readers) != 1 || readers[0].DestinationID != "receiver" {
		t.Fatalf("failed to read the projected enrollment: %+v %v", readers, err)
	}
	if err := os.Chmod(filepath.Join(dir, "snapshot"), 0660); err != nil {
		t.Fatal(err)
	}
	if _, err := readEnrollmentFile(installed, true); err == nil {
		t.Fatal("accepted a group-writable reader enrollment target")
	}
	if _, err := readEnrollmentFile(installed, false); err != nil {
		t.Fatalf("changed producer enrollment compatibility: %v", err)
	}
}
