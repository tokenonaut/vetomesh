package observation

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tokenonaut/vetomesh/internal/adapters/tetragon"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestWorkerPolicyReadKeepsTheEnrolledPeerUntilTheReply(t *testing.T) {
	for _, mode := range []string{"current", "unknown peer", "different executable", "replacement during read", "helper accepts", "helper rejects before read", "helper rejects after read"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "rpc")
			l, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			srv := grpc.NewServer(grpc.ForceServerCodec(testPolicyServerCodec{}), grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
				calls.Add(1)
				if err := stream.RecvMsg(&struct{}{}); err != nil {
					return err
				}
				if mode == "replacement during read" {
					if err := os.Rename(path, path+".old"); err != nil {
						return err
					}
					next, err := net.Listen("unix", path)
					if err != nil {
						return err
					}
					t.Cleanup(func() { next.Close() })
				}
				return stream.SendMsg(testPolicyString(1, testPolicyRow()))
			}))
			go srv.Serve(l)
			t.Cleanup(srv.Stop)
			var st unix.Stat_t
			if err := unix.Lstat(path, &st); err != nil {
				t.Fatal(err)
			}
			self, err := os.Open("/proc/self/exe")
			if err != nil {
				t.Fatal(err)
			}
			defer self.Close()
			h := sha256.New()
			if _, err := io.Copy(h, self); err != nil {
				t.Fatal(err)
			}
			digest := fmt.Sprintf("sha256:%x", h.Sum(nil))
			if mode == "different executable" {
				digest = "sha256:" + strings.Repeat("0", 64)
			}
			e := registrySensorEnrollment{ExecutableDigest: digest, SocketDevice: st.Dev, SocketInode: st.Ino}
			var verify sensorExecVerifier
			helperChecks := 0
			if strings.HasPrefix(mode, "helper") {
				var checked *net.UnixConn
				verify = func(_ context.Context, conn *net.UnixConn) error {
					helperChecks++
					if checked != nil && conn != checked {
						t.Error("executable proof changed connections")
					}
					checked = conn
					if want := int32(helperChecks - 1); calls.Load() != want {
						t.Errorf("helper check %d occurred after %d calls", helperChecks, calls.Load())
					}
					if mode == "helper rejects before read" || mode == "helper rejects after read" && helperChecks == 2 {
						return errors.New("unavailable executable proof")
					}
					return nil
				}
			}
			got, err := readEnrolledWorkerPolicies(t.Context(), e, path, func(p string, enrolled registrySensorEnrollment) bool {
				var id unix.Stat_t
				return unix.Lstat(p, &id) == nil && id.Dev == enrolled.SocketDevice && id.Ino == enrolled.SocketInode
			}, func(peer *unix.Ucred, fd int, _ string) bool {
				n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
				return mode != "unknown peer" && peer.Pid == int32(os.Getpid()) && peer.Uid == uint32(os.Geteuid()) && n == 0 && err == nil
			}, verify)
			if mode == "current" || mode == "helper accepts" {
				if err != nil || len(got) != 1 || calls.Load() != 1 || mode == "helper accepts" && helperChecks != 2 {
					t.Fatal(got, err, calls.Load())
				}
				return
			}
			wantRPC := mode == "replacement during read" || mode == "helper rejects after read"
			if err == nil || got != nil || (calls.Load() != 0) != wantRPC {
				t.Fatalf("mismatched or replaced peer returned evidence: %+v, %v, %d calls", got, err, calls.Load())
			}
		})
	}
}

func TestWorkerPolicyRPCUsesTheSuppliedConnectionAndAllDomains(t *testing.T) {
	for _, mode := range []string{"loaded", "empty", "wrong envelope", "duplicate state", "unknown mode", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			l, err := net.Listen("unix", filepath.Join(t.TempDir(), "sensor"))
			if err != nil {
				t.Fatal(err)
			}
			var body []byte
			row := testPolicyRow()
			switch mode {
			case "empty":
			case "wrong envelope":
				body = testPolicyString(2, row)
			case "duplicate state":
				body = testPolicyString(1, append(row, 72, 1))
			case "unknown mode":
				row[len(row)-1] = 9
				body = testPolicyString(1, row)
			case "oversize":
				body = make([]byte, 128<<10)
			default:
				body = testPolicyString(1, row)
			}
			srv := grpc.NewServer(grpc.ForceServerCodec(testPolicyServerCodec{}), grpc.UnknownServiceHandler(func(_ any, s grpc.ServerStream) error {
				if got, _ := grpc.MethodFromServerStream(s); got != "/tetragon.FineGuidanceSensors/ListTracingPolicies" {
					t.Errorf("unexpected sensor RPC: %s", got)
				}
				if err := s.RecvMsg(&struct{}{}); err != nil {
					return err
				}
				return s.SendMsg(body)
			}))
			go srv.Serve(l)
			t.Cleanup(srv.Stop)
			c, err := net.Dial("unix", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			got, stop, err := readDaemonPolicies(t.Context(), c)
			if stop != nil {
				defer stop()
			}
			switch mode {
			case "loaded":
				if err != nil || len(got) != 1 {
					t.Fatal(got, err)
				}
				p := got[0]
				if p.Name != "demo" || p.Namespace != "worker" || p.Domain != "k8s" || p.State != "TP_STATE_ENABLED" || p.Mode != "TP_MODE_MONITOR_ONLY" ||
					p.Error != "" || len(p.Sensors) != 1 || p.Sensors[0] != "generic_tracepoint" {
					t.Fatalf("unexpected decoded policy: %+v", p)
				}
			case "empty":
				if err != nil || len(got) != 0 {
					t.Fatal(got, err)
				}
			default:
				if err == nil || got != nil {
					t.Fatalf("invalid wire response was accepted: %+v, %v", got, err)
				}
			}
		})
	}
}

func TestWorkerPolicyCodecRejectsIncompleteOrAmbiguousRows(t *testing.T) {
	for _, body := range [][]byte{
		{0x0a, 0x03, 0x12, 0x04, 'x'},
		testPolicyString(1, append(testPolicyRow(), 0x6a, 0x01, 'x')),
		testPolicyString(1, []byte{0x12, 0x01, 'a', 0x50, 0x01}),
		testPolicyString(1, []byte{0x12, 0x01, 0xff}),
	} {
		var got []tetragon.SensorPolicy
		if err := (policyWire{}).Unmarshal(body, &got); err == nil {
			t.Fatalf("ambiguous response was accepted: %x", body)
		}
	}
}

func testPolicyRow() []byte {
	row := testPolicyString(2, []byte("demo"))
	row = append(row, testPolicyString(3, []byte("worker"))...)
	row = append(row, testPolicyString(5, []byte("generic_tracepoint"))...)
	row = append(row, 72, 1)
	row = append(row, testPolicyString(13, []byte("k8s"))...)
	return append(row, 88, 3)
}

func testPolicyString(field protowire.Number, value []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, field, protowire.BytesType), value)
}

type testPolicyServerCodec struct{}

func (testPolicyServerCodec) Name() string                  { return "proto" }
func (testPolicyServerCodec) Marshal(v any) ([]byte, error) { return v.([]byte), nil }
func (testPolicyServerCodec) Unmarshal(b []byte, _ any) error {
	if len(b) != 0 {
		return errors.New("list selected a domain")
	}
	return nil
}
