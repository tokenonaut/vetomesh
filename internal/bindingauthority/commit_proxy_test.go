package bindingauthority

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// dropCommitAcknowledgment is a one-client loopback proxy for this disposable
// PostgreSQL test. It closes the client after the server reports COMMIT.
func dropCommitAcknowledgment(t *testing.T, dsn, login string) (string, <-chan struct{}) {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatal("commit ambiguity harness requires a numeric loopback PostgreSQL URL")
	}
	upstream := u.Host
	listen, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listen.Close() })
	commit := make(chan struct{})
	go func() {
		client, err := listen.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		server, err := net.DialTimeout("tcp", upstream, 5*time.Second)
		if err != nil {
			return
		}
		defer server.Close()
		client.SetDeadline(time.Now().Add(10 * time.Second))
		server.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := forwardStartup(client, server); err != nil {
			return
		}
		var committing atomic.Bool
		go func() {
			defer server.Close()
			for {
				body, err := readFrame(client, 5)
				if err != nil {
					return
				}
				if body[0] == 'Q' && strings.TrimRight(string(body[5:]), "\x00") == "COMMIT" {
					committing.Store(true)
				}
				if _, err := server.Write(body); err != nil {
					return
				}
			}
		}()
		for {
			body, err := readFrame(server, 5)
			if err != nil {
				return
			}
			if committing.Load() && body[0] == 'C' && strings.TrimRight(string(body[5:]), "\x00") == "COMMIT" {
				close(commit)
				return
			}
			if _, err := client.Write(body); err != nil {
				return
			}
		}
	}()
	u.Host = listen.Addr().String()
	u.User = url.UserPassword(login, "binding-authority-test-only")
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String(), commit
}

func forwardStartup(client, server net.Conn) (int, error) {
	startup, err := readFrame(client, 4)
	if err != nil {
		return 0, err
	}
	return server.Write(startup)
}

func readFrame(source io.Reader, headerSize int) ([]byte, error) {
	header := make([]byte, headerSize)
	if _, err := io.ReadFull(source, header); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[headerSize-4:])
	if length < 4 || length > 1<<20 {
		return nil, errors.New("test PostgreSQL frame outside bounds")
	}
	frame := append(header, make([]byte, int(length)-4)...)
	_, err := io.ReadFull(source, frame[headerSize:])
	return frame, err
}
