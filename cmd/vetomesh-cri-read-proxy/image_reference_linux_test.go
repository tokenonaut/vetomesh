package main

import (
	"context"
	"strings"
	"testing"
	"time"

	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func TestImageReferenceDoesNotWithdrawEnrolledContainer(t *testing.T) {
	const ipv6Image = "[2001:db8::1]:5000/team/observer"
	ipv6Manifest := ipv6Image + "@sha256:" + strings.Repeat("c", 64)
	scoped := &cri.ContainerStatusRequest{ContainerId: testScope.ContainerID, Verbose: true}
	running := &cri.ListContainersRequest{Filter: &cri.ContainerFilter{State: &cri.ContainerStateValue{State: cri.ContainerState_CONTAINER_RUNNING}}}

	for _, test := range []struct {
		name, listed, image, inspected, wantListed string
	}{
		{"IPv6 tag", ipv6Image + ":stable", ipv6Image + ":stable", ipv6Image + ":stable", ipv6Image + ":stable"},
		{"qualified IPv6 manifest", "docker-pullable://" + ipv6Manifest, ipv6Image + ":stable", ipv6Manifest, "docker-pullable://" + ipv6Manifest},
		{"invalid optional list value", "private\nannotation", "fixture/repo:tag", testRef, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			opt := activeFixture()
			opt.alter = func(_ string, value any) {
				switch row := value.(type) {
				case *cri.ListContainersResponse:
					row.Containers[0].ImageRef = test.listed
				case *cri.ContainerStatusResponse:
					row.Status.Image.Image = test.image
					row.Status.ImageRef = test.inspected
				}
			}
			conn, _, _ := sockets(t, opt)
			client := cri.NewRuntimeServiceClient(conn)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			list, err := client.ListContainers(ctx, running)
			if err != nil || len(list.GetContainers()) != 1 {
				t.Fatalf("enrolled container missing from list: %v", err)
			}
			c := list.Containers[0]
			if c.Id != testScope.ContainerID || c.PodSandboxId != testScope.SandboxID || c.ImageRef != test.wantListed {
				t.Fatal("container identity or optional image projection changed")
			}
			status, err := client.ContainerStatus(ctx, scoped)
			if err != nil || status.GetStatus().GetId() != c.Id ||
				status.GetStatus().GetImage().GetImage() != test.image || status.GetStatus().GetImageRef() != test.inspected {
				t.Fatalf("required scoped status fields changed: %v", err)
			}
		})
	}
}
