package observation

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestComponentMountWitnessRequiresCurrentFinalReply(t *testing.T) {
	_, nsErr := os.Stat("/proc/self/ns/time")
	if nsErr != nil && !errors.Is(nsErr, unix.ENOENT) {
		t.Fatal(nsErr)
	}
	dir, err := os.MkdirTemp("", "vm140-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	for i, trial := range []struct {
		name string
		want bool
	}{
		{"confirmed", true},
		{"withdrawn", false},
		{"replayed nonce", false},
		{"changed source", false},
		{"missing time namespace", false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			missing := trial.name == "missing time namespace"
			if nsErr != nil && !missing {
				t.Skip("valid initial witness evidence requires /proc/self/ns/time, which is absent")
			}
			path := filepath.Join(dir, fmt.Sprintf("w%d", i))
			server, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(2 * time.Second))
			nsDev, nsIno := mountTimeNamespace()
			boot := mountBootTime()
			if boot <= 0 {
				t.Fatal("cannot read CLOCK_BOOTTIME")
			}
			now := time.Now().UTC()
			original := mountWitnessEvidence{
				Root: mountObject{7, 11, 42}, Member: mountObject{7, 18, 42}, DiskSequence: 4,
				ObservedAt: now, ExpiresAt: now.Add(componentWindow), BootExpires: boot + int64(componentWindow),
				TimeNSDevice: nsDev, TimeNSInode: nsIno,
			}
			if missing {
				original.TimeNSDevice, original.TimeNSInode = 0, 0
				if original.fresh() {
					t.Fatal("unexpired evidence without a time namespace was treated as fresh")
				}
			}
			const digest = "enrolled test configuration"
			finished := make(chan error, 1)
			go func() {
				finished <- serveMountWitnessFixture(server, original, digest, trial.name)
			}()
			conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			w := componentMountWitness{conn: conn, configDigest: digest,
				authenticated: func() bool { return markerCRIPeer(conn, uint32(os.Geteuid())) }}
			proof, ok := w.exchange("measure")
			if missing {
				if err := <-finished; err != nil {
					t.Fatal(err)
				}
				if ok || proof != (mountWitnessEvidence{}) {
					t.Fatalf("accepted initial reply without a time namespace: %+v", proof)
				}
				return
			}
			if !ok || proof != original {
				t.Fatalf("valid begin failed: %+v", proof)
			}
			w.proof = proof
			got := w.confirm()
			if (got != nil) != trial.want {
				t.Fatalf("final mount evidence = %+v, want affirmative = %t", got, trial.want)
			}
			if got != nil && (got.ObservedAt != original.ObservedAt || got.ExpiresAt != original.ExpiresAt || got.DiskSequence != original.DiskSequence) {
				t.Fatalf("final measurement refreshed or replaced original evidence: %+v", got)
			}
			if err := <-finished; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func serveMountWitnessFixture(server *net.UnixListener, proof mountWitnessEvidence, digest, trial string) error {
	conn, err := server.AcceptUnix()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var begin, final mountWitnessChallenge
	if !readMountWitnessPacket(conn, &begin) || !begin.valid("measure", digest) ||
		!writeMountWitnessPacket(conn, mountWitnessReply{begin, proof}) {
		return fmt.Errorf("begin challenge failed")
	}
	if trial == "missing time namespace" {
		return nil
	}
	if !readMountWitnessPacket(conn, &final) || !final.valid("confirm", digest) || final.Nonce == begin.Nonce {
		return fmt.Errorf("final challenge failed")
	}
	switch trial {
	case "withdrawn":
		return nil
	case "replayed nonce":
		final.Nonce = begin.Nonce
	case "changed source":
		proof.DiskSequence++
	}
	if !writeMountWitnessPacket(conn, mountWitnessReply{final, proof}) {
		return fmt.Errorf("final response failed")
	}
	return nil
}

func TestComponentMountLeaseUsesTheOriginalOpenFileDescription(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "lease-")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	fd := int(file.Fd())
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	inherited, err := unix.Dup(fd)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(inherited)
	other, err := os.Open(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if !activeComponentLease(inherited, st) || activeComponentLease(int(other.Fd()), st) {
		t.Fatal("an exclusive lock must be active on the inherited description")
	}
	if err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if activeComponentLease(inherited, st) {
		t.Fatal("a shared lock supplied exclusive provisioning evidence")
	}
}
