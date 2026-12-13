package collector

import (
	"strings"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/telemetry"
)

func TestDecodeBatchRejectsConflictingWireFieldsBeforeCommit(t *testing.T) {
	stream := telemetry.Stream{TenantID: "tenant", ClusterUID: "cluster", NodeUID: "node", BootID: "boot", AgentInstanceID: "worker", Epoch: 1}
	const good = `{"sequence":"1","fact":"MATCHED","native":"AQI="}`
	for label, item := range map[string]string{
		"explicit stream":    strings.Replace(good, "{", `{"stream":"other",`, 1),
		"duplicate position": strings.Replace(good, "{", `{"sequence":"2",`, 1),
		"unknown process":    strings.Replace(good, "{", `{"startTimeNS":"100",`, 1),
		"non-source fact":    strings.Replace(good, "MATCHED", "RECEIVED_DURABLY", 1),
		"zero sequence":      strings.Replace(good, `"1"`, `"0"`, 1),
	} {
		t.Run(label, func(t *testing.T) {
			events, originals, err := decodeBatch(strings.NewReader("["+good+","+item+"]"), stream)
			if err == nil || len(events) != 0 || len(originals) != 0 {
				t.Fatal("returned a partial group for an invalid member")
			}
		})
	}
	body := "[" + strings.Repeat(good+",", telemetry.MaxCollectorBatchRecords) + good + "]"
	if _, _, err := decodeBatch(strings.NewReader(body), stream); err == nil {
		t.Fatal("accepted too many records")
	}
}
