package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGapReportAfterReplay(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(t.TempDir(), "config.json")
	const config = `{"ID":"spool","DestinationID":"private-sink","Boundary":"FINAL_DESTINATION_COMMIT","MaxRecords":4,"MaxBytes":4194304,"Stream":{"TenantID":"lab","ClusterUID":"cluster","NodeUID":"worker","BootID":"boot","AgentInstanceID":"agent","Epoch":18446744073709551615}}`
	if err := os.WriteFile(cfg, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--dir", dir, "--config", cfg}
	invoke := func(cmd, input string) string {
		t.Helper()
		var output bytes.Buffer
		if err := run(t.Context(), append([]string{cmd}, args...), strings.NewReader(input), &output); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		return output.String()
	}
	invoke("init", "")
	const header = `{"schema":"vetomesh.spool.gaps.v1","spoolId":"spool","stream":{"tenantId":"lab","clusterUid":"cluster","nodeUid":"worker","bootId":"boot","agentInstanceId":"agent","epoch":"18446744073709551615"},"retiredSequence":"0",`
	if got := invoke("gaps", ""); got != header+`"tailSequence":"0","sequenceGaps":"0","retiredGaps":"0","rangeCount":"0"}`+"\n" {
		t.Fatalf("empty report: %s", got)
	}
	var input strings.Builder
	for _, sequence := range []string{"7", "9", "10", "18446744073709551615"} {
		input.WriteString(`{"sequence":"` + sequence + `","fact":"MATCHED","native":"cHJpdmF0ZQ=="}` + "\n")
	}
	invoke("enqueue", input.String())
	before := invoke("stats", "")
	invoke("enqueue", input.String())
	const want = header + `"tailSequence":"18446744073709551615","sequenceGaps":"18446744073709551605","retiredGaps":"0","rangeCount":"2"}
{"first":"8","last":"8"}
{"first":"11","last":"18446744073709551614"}
`
	if got := invoke("gaps", ""); got != want {
		t.Fatalf("report: %s", got)
	}
	if got := invoke("stats", ""); got != before {
		t.Fatalf("changed stats: %s", got)
	}
	for _, extra := range [][]string{{"--help"}, {"--destination", "unused"}, {"--config", cfg}, {"--dir", dir}, {"-h"}, {"extra"}} {
		var out bytes.Buffer
		if err := run(t.Context(), append(append([]string{"gaps"}, args...), extra...), nil, &out); err == nil || out.Len() != 0 {
			t.Errorf("accepted unrelated or repeated args %v", extra)
		}
	}
	reader, writer := io.Pipe()
	reader.Close()
	defer writer.Close()
	if err := run(t.Context(), append([]string{"gaps"}, args...), nil, writer); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write failure: %v", err)
	}
}
