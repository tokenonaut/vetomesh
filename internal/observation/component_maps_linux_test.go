package observation

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMappedMemberUsesKernelObjectIdentity(t *testing.T) {
	member := mountObject{Device: unix.Mkdev(7, 42), Inode: 112}
	const old = "7f8000-7f9000 r-xp 00001000 07:2a 112 /run/live/libfixture.so\n"
	const new = "7fb000-7fc000 r-xp 00001000 07:2b 175 /run/fixed/libfixture.so\n"
	for _, trial := range []struct {
		name string
		maps string
		want bool
	}{
		{"old object remains mapped", old + "7fa000-7fb000 r--p 00002000 07:2a 112 /run/live/libfixture.so\n", true},
		{"same name different object", new, false},
		{"old and fixed both executable", old + new, false},
		{"path supplies no identity", strings.Replace(old, "07:2a 112", "07:2a 113", 1), false},
		{"writable mapping", strings.Replace(old, "r-xp", "rwxp", 1), false},
		{"unlinked mapping", strings.TrimSuffix(old, "\n") + " (deleted)\n", false},
		{"incomplete maps read", strings.TrimSuffix(old, "\n"), false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			rows, err := matchMappedMember([]byte(trial.maps), member, "libfixture.so")
			if (err == nil) != trial.want {
				t.Fatalf("mapping = %+v, error = %v", rows, err)
			}
			if trial.want && (len(rows) != 1 || rows[0] != (componentMapping{0x7f8000, 0x7f9000, 0x1000})) {
				t.Fatalf("did not preserve exact VMA: %+v", rows)
			}
		})
	}
}
