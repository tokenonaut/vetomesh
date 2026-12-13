package main

import (
	"encoding/json"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func TestDirectProjectionEnrollmentExcludesMarkerRole(t *testing.T) {
	cfg := testScope
	peer, upstream := uint32(2001), uint32(0)
	cfg.PeerUID, cfg.UpstreamUID, cfg.UpstreamInode = &peer, &upstream, 99
	cfg.Role, cfg.ProjectDirectImage = "binding", true
	check := func(role string, expected bool) {
		t.Helper()
		wire, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := parseEnrollment(wire, role)
		if (err == nil) != expected || expected && !got.ProjectDirectImage {
			t.Fatalf("direct projection for %s: %v", role, err)
		}
	}
	check("binding", true)
	cfg.Role, cfg.UpstreamPath = markerRole, "/run/containerd/containerd.sock"
	check(markerRole, false)
}

func TestScopedDirectImageProjection(t *testing.T) {
	configID := "sha256:" + strings.Repeat("a", 64)
	for _, trial := range []struct {
		name, role, imageID string
		direct              bool
	}{
		{"opted in", "binding", configID, true},
		{"missing typed runtime evidence", "binding", "", true},
		{"legacy caller", "binding", configID, false},
		{"marker caller", markerRole, configID, false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			cfg := activeFixture()
			cfg.role, cfg.directImage = trial.role, trial.direct
			cfg.alter = func(_ string, value any) {
				switch reply := value.(type) {
				case *cri.ListContainersResponse:
					c := reply.Containers[0]
					c.ImageRef, c.ImageId, c.CreatedAt = configID, trial.imageID, 200
					c.Image = &cri.ImageSpec{Image: configID, UserSpecifiedImage: testRef, RuntimeHandler: "private",
						Annotations: map[string]string{"private": "not exposed"}}
				case *cri.ContainerStatusResponse:
					reply.Status.ImageId, reply.Status.StartedAt = trial.imageID, 201
				}
			}
			conn, _, _ := sockets(t, cfg)
			client := cri.NewRuntimeServiceClient(conn)
			running := &cri.ContainerFilter{State: &cri.ContainerStateValue{State: cri.ContainerState_CONTAINER_RUNNING}}
			list, err := client.ListContainers(t.Context(), &cri.ListContainersRequest{Filter: running})
			if trial.direct && trial.imageID == "" {
				if status.Code(err) != codes.FailedPrecondition {
					t.Fatalf("missing typed config yielded a response: %v %v", list, err)
				}
				return
			}
			if err != nil || len(list.Containers) != 1 {
				t.Fatal(list, err)
			}
			row := list.Containers[0]
			stat, err := client.ContainerStatus(t.Context(), &cri.ContainerStatusRequest{ContainerId: testScope.ContainerID})
			if err != nil {
				t.Fatal(stat, err)
			}
			if trial.direct {
				if row.ImageRef != configID || row.ImageId != configID || row.CreatedAt != 200 ||
					row.GetImage().GetUserSpecifiedImage() != testRef || row.GetImage().GetImage() != "" ||
					row.GetImage().GetRuntimeHandler() != "" || len(row.GetImage().GetAnnotations()) != 0 ||
					stat.Status.ImageRef != testRef || stat.Status.ImageId != configID || stat.Status.StartedAt != 201 {
					t.Fatalf("direct projection changed or exposed fields: list %v status %v", row, stat)
				}
			} else if row.ImageId != "" || row.Image != nil || stat.Status.ImageId != "" {
				t.Fatalf("typed evidence leaked without opt-in: list %v status %v", row, stat)
			}
			if trial.role == markerRole && (row.ImageRef != "" || stat.Status.ImageRef != "" || stat.Status.Image != nil) {
				t.Fatalf("marker disclosed image metadata: list %v status %v", row, stat)
			}
		})
	}
}
