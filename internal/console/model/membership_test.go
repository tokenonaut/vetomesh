package model_test

import (
	"testing"
	"time"

	"github.com/tokenonaut/vetomesh/internal/console/model"
)

func TestMembershipUsesOnlyCompleteRostersAndSplitsBoots(t *testing.T) {
	snapshot := func(id, boot string, n int) model.Snapshot {
		return model.Snapshot{SnapshotID: id, AsOf: time.Unix(int64(n), 0), Completeness: "COMPLETE",
			Hosts: []model.Host{{ID: "h", BootID: boot}}, Entities: []model.Entity{{ID: "svc", HostID: "h"}},
			Systems: []model.System{{ID: "one", EntityIDs: []string{"svc"}}, {ID: "two", EntityIDs: []string{"svc"}}}}
	}
	a, b, c, d := snapshot("a", "boot1", 1), snapshot("b", "boot1", 2), snapshot("c", "boot1", 3), snapshot("d", "boot2", 4)
	b.Systems = nil
	b.Completeness = "PARTIAL"
	c.Systems = c.Systems[:1]
	history := model.Intervals([]model.Snapshot{a, b, c, d})
	if len(history) != 4 || history[0].FromSnapshotID != "a" || history[0].ToSnapshotID != "d" || history[1].ToSnapshotID != "c" || history[2].BootID != "boot2" || history[2].To != nil || history[3].SystemID != "two" {
		t.Fatalf("history: %+v", history)
	}
}
