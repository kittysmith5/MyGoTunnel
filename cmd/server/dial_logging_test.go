package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"mygotunnel/internal/config"
	"mygotunnel/internal/tunnel"
)

func TestTargetDialFamilyComesFromActualAttempt(t *testing.T) {
	for _, tc := range []struct{ ip, want string }{{"127.0.0.1", "tcp4"}, {"::1", "tcp6"}} {
		err := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP(tc.ip), Port: 443}, Err: syscall.ENETUNREACH}
		attrs := targetDialLogAttrs(nil, err)
		if attrs[1] != tc.want || attrs[3] != "NETWORK" {
			t.Fatalf("%s: %v", tc.ip, attrs)
		}
	}
	attrs := targetDialLogAttrs(nil, &net.DNSError{Err: "timeout", IsTimeout: true})
	if attrs[1] != "tcp" || attrs[3] != "DNS" {
		t.Fatalf("DNS failure invented an address family: %v", attrs)
	}
}

func TestFailedErrorReplyKeepsOneRootDialFailure(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	defer client.Close()
	var logs bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleTunnelContext(context.Background(), failingWatchDeadlineConn{server}, &config.ServerConfig{AuthToken: "reply-log-test"}, slog.New(slog.NewJSONHandler(&logs, nil)), func() {}, nil)
	}()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.SendSetup(client, "reply-log-test", target); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(client).ReadString('\n')
	if err != nil || line != "OK\n" {
		t.Fatalf("AUTH: %q %v", line, err)
	}
	// The wrapper makes watcher cleanup close ingress only after the target
	// dial completes. This keeps a real REFUSED deterministic while also
	// forcing the error reply to fail.
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handler did not finish")
	}
	dec := json.NewDecoder(strings.NewReader(logs.String()))
	failed := 0
	for {
		var row map[string]any
		if err := dec.Decode(&row); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if row["msg"] != "failed" {
			continue
		}
		failed++
		if row["stage"] != "dial" || row["reply_failed"] != true || row["target_error_code"] != "REFUSED" || row["error_errno"] != float64(syscall.ECONNREFUSED) || row["setup_watch_close_reason"] == nil {
			t.Fatalf("root failure lost or duplicated: %v", row)
		}
	}
	if failed != 1 {
		t.Fatalf("want one root failure, got %d: %s", failed, logs.String())
	}
}

type failingWatchDeadlineConn struct{ net.Conn }

func (failingWatchDeadlineConn) SetReadDeadline(time.Time) error {
	return net.ErrClosed
}
