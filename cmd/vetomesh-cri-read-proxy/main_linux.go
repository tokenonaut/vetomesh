// Command vetomesh-cri-read-proxy serves one opt-in enrolled role.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tokenonaut/vetomesh/internal/scenario"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const upstreamSocket = "/run/k3s/containerd/containerd.sock"

const markerRole = "marker"

var (
	fullID     = regexp.MustCompile("^[0-9a-f]{64}$")
	uuid       = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
	dnsLabel   = regexp.MustCompile("^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
	badInstall = errors.New("invalid or unavailable CRI proxy installation")
)

type enrollment struct {
	Role               string  `json:"role"`
	BootID             string  `json:"bootID"`
	PeerUID            *uint32 `json:"peerUID"`
	UpstreamUID        *uint32 `json:"upstreamUID"`
	UpstreamDevice     uint64  `json:"upstreamDevice"`
	UpstreamInode      uint64  `json:"upstreamInode"`
	UpstreamPath       string  `json:"upstreamPath,omitempty"`
	Namespace          string  `json:"namespace"`
	PodName            string  `json:"podName"`
	PodUID             string  `json:"podUID"`
	SandboxID          string  `json:"sandboxID"`
	SandboxAttempt     uint32  `json:"sandboxAttempt"`
	ContainerName      string  `json:"containerName"`
	ContainerID        string  `json:"containerID"`
	ContainerAttempt   uint32  `json:"containerAttempt"`
	ProjectDirectImage bool    `json:"projectDirectImage,omitempty"`
}

func validName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if len(part) > 63 || !dnsLabel.MatchString(part) {
			return false
		}
	}
	return true
}

func parseEnrollment(raw []byte, role string) (enrollment, error) {
	var c enrollment
	fields := "role bootID peerUID upstreamUID upstreamDevice upstreamInode namespace podName podUID sandboxID sandboxAttempt containerName containerID containerAttempt"
	if role != markerRole && role != "binding" && role != "capability" {
		return c, badInstall
	}
	keys, err := scenario.ReadExactJSONObject(raw)
	if err != nil {
		return c, badInstall
	}
	_, hasUpstreamPath := keys["upstreamPath"]
	if role == markerRole || hasUpstreamPath {
		fields += " upstreamPath"
	}
	if value, enrolled := keys["projectDirectImage"]; enrolled {
		if role == markerRole || value != true {
			return c, badInstall
		}
		fields += " projectDirectImage"
	}
	required := strings.Fields(fields)
	if len(keys) != len(required) {
		return c, badInstall
	}
	for _, key := range required {
		if keys[key] == nil {
			return c, badInstall
		}
	}
	if json.Unmarshal(raw, &c) != nil || c.Role != role || !uuid.MatchString(c.BootID) || !uuid.MatchString(c.PodUID) ||
		c.PeerUID == nil || *c.PeerUID == 0 || c.UpstreamUID == nil || *c.PeerUID == *c.UpstreamUID ||
		c.UpstreamInode == 0 || !fullID.MatchString(c.ContainerID) || !fullID.MatchString(c.SandboxID) || c.ContainerID == c.SandboxID ||
		!dnsLabel.MatchString(c.Namespace) || len(c.Namespace) > 63 || !validName(c.PodName) {
		return enrollment{}, badInstall
	}
	if hasUpstreamPath && (!filepath.IsAbs(c.UpstreamPath) || filepath.Clean(c.UpstreamPath) != c.UpstreamPath ||
		c.UpstreamPath == "/" || len(c.UpstreamPath) >= 108 || strings.ContainsRune(c.UpstreamPath, 0)) {
		return enrollment{}, badInstall
	}
	if role == markerRole {
		if !dnsLabel.MatchString(c.ContainerName) || len(c.ContainerName) > 63 {
			return enrollment{}, badInstall
		}
	} else if c.ContainerName != "target" {
		return enrollment{}, badInstall
	}
	return c, nil
}

// All production socket/config parents are fixed root-controlled paths.
func protectedParents(path string) error {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return badInstall
		}
		if dir == "/" {
			return nil
		}
	}
}

func config(role string) (enrollment, error) {
	path := filepath.Join("/etc/vetomesh-cri-read", role+".json")
	if err := protectedParents(path); err != nil {
		return enrollment{}, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return enrollment{}, badInstall
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return enrollment{}, badInstall
	}
	b, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(b) > 8192 {
		return enrollment{}, badInstall
	}
	return parseEnrollment(b, role)
}

func verifyUpstream(path string, c enrollment) error {
	if err := protectedParents(path); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm()&0002 != 0 {
		return badInstall
	}
	id := st.Sys().(*syscall.Stat_t)
	if id.Uid != *c.UpstreamUID || uint64(id.Dev) != c.UpstreamDevice || id.Ino != c.UpstreamInode {
		return badInstall
	}
	return nil
}

func unixPeer(c net.Conn, uid uint32) bool {
	sock, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := sock.SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	var readErr error
	err = raw.Control(func(fd uintptr) { peer, readErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	return err == nil && readErr == nil && peer != nil && peer.Pid > 0 && peer.Uid == uid
}

type uidListener struct {
	net.Listener
	uid uint32
}

func (l *uidListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if unixPeer(c, l.uid) {
			return c, nil
		}
		c.Close()
	}
}

func proxyServer(c enrollment, path string, upUID uint32, currentBoot func() bool, currentSocket func() error) (*grpc.Server, func(), error) {
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		if currentSocket() != nil {
			return nil, badInstall
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, "unix", path)
		if err != nil {
			return nil, badInstall
		}
		if !unixPeer(conn, upUID) || currentSocket() != nil {
			conn.Close()
			return nil, badInstall
		}
		return conn, nil
	}
	upstream, err := grpc.NewClient("passthrough:///enrolled-cri", grpc.WithContextDialer(dial), grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(256<<10), grpc.MaxCallSendMsgSize(4<<10)))
	if err != nil {
		return nil, nil, err
	}
	slots := make(chan struct{}, 8)
	guard := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			return nil, status.Error(codes.ResourceExhausted, "proxy busy")
		}
		if !currentBoot() || currentSocket() != nil {
			return nil, unavailable
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		response, err := next(ctx, req)
		if err == nil && (!currentBoot() || currentSocket() != nil || ctx.Err() != nil) {
			return nil, unavailable
		}
		return response, err
	}
	srv := grpc.NewServer(grpc.UnaryInterceptor(guard), grpc.MaxRecvMsgSize(4<<10), grpc.MaxSendMsgSize(8<<10), grpc.MaxConcurrentStreams(4),
		grpc.MaxHeaderListSize(8<<10), grpc.ConnectionTimeout(3*time.Second), grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: 30 * time.Second}))
	service := &readService{cfg: c, upstream: cri.NewRuntimeServiceClient(upstream)}
	cri.RegisterRuntimeServiceServer(srv, service)
	if c.Role != markerRole {
		cri.RegisterImageServiceServer(srv, service)
	}
	return srv, func() { upstream.Close() }, nil
}

func socketActivated(role string) (net.Listener, error) {
	want := filepath.Join("/run/vetomesh-cri-read", role, "containerd.sock")
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" || os.Getenv("LISTEN_FDNAMES") != "cri-read" || protectedParents(want) != nil {
		return nil, badInstall
	}
	dir, err := os.Lstat(filepath.Dir(want))
	if err != nil || dir.Mode().Perm()&0007 != 0 {
		return nil, badInstall
	}
	st, err := os.Lstat(want)
	if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0660 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, badInstall
	}
	f := os.NewFile(3, "cri-read")
	if f == nil {
		return nil, badInstall
	}
	defer f.Close()
	l, err := net.FileListener(f)
	if err != nil {
		return nil, err
	}
	if l.Addr().Network() != "unix" || l.Addr().String() != want {
		l.Close()
		return nil, badInstall
	}
	return l, nil
}

func serve(role string) error {
	if role != "binding" && role != "capability" && role != markerRole {
		return badInstall
	}
	cfg, err := config(role)
	if err != nil {
		return err
	}
	if uint32(os.Geteuid()) == *cfg.PeerUID || uint32(os.Geteuid()) == *cfg.UpstreamUID || os.Geteuid() == 0 {
		return badInstall
	}
	currentBoot := func() bool {
		observed, err := config(role)
		if err != nil || !reflect.DeepEqual(observed, cfg) {
			return false
		}
		raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		return err == nil && strings.TrimSpace(string(raw)) == cfg.BootID
	}
	path := upstreamSocket
	if cfg.UpstreamPath != "" {
		path = cfg.UpstreamPath
	}
	currentSocket := func() error { return verifyUpstream(path, cfg) }
	if !currentBoot() || currentSocket() != nil {
		return badInstall
	}
	var l net.Listener
	if role == markerRole {
		l, err = bindMarkerListener(markerStageSocket, uint32(os.Geteuid()))
	} else {
		l, err = socketActivated(role)
	}
	if err != nil {
		return err
	}
	defer l.Close()
	srv, cleanup, err := proxyServer(cfg, path, *cfg.UpstreamUID, currentBoot, currentSocket)
	if err != nil {
		return err
	}
	defer cleanup()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go func() { <-ctx.Done(); srv.Stop() }()
	if role == markerRole && notifyMarkerReady() != nil {
		return badInstall
	}
	return srv.Serve(&uidListener{Listener: l, uid: *cfg.PeerUID})
}

func main() {
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "serve":
		err = serve(os.Args[2])
	case len(os.Args) == 2 && (os.Args[1] == "publish-marker" || os.Args[1] == "cleanup-marker"):
		err = manageMarkerPublication(os.Args[1] == "publish-marker")
	default:
		fmt.Fprintln(os.Stderr, "usage: vetomesh-cri-read-proxy serve binding|capability|marker, publish-marker, or cleanup-marker")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
