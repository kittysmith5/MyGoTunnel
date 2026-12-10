package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"mygotunnel/internal/socks5"
)

func TestSOCKSProtocolReasonKeepsTransportAndAuthBoundaries(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	if err := server.SetReadDeadline(time.Now().Add(-time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	transportTimeout := socks5.Handshake(server)
	var network net.Error
	if !errors.As(transportTimeout, &network) || !network.Timeout() {
		t.Fatalf("expected real network read timeout: %v", transportTimeout)
	}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"version", socks5.ErrNotSOCKS5, "socks_protocol"},
		{"wrapped-version", fmt.Errorf("handshake: %w", socks5.ErrNotSOCKS5), "socks_protocol"},
		{"same-text-untyped", errors.New("not SOCKS5"), "error"},
		{"read-timeout", transportTimeout, "timeout"},
		{"deadline", context.DeadlineExceeded, "timeout"},
		{"EOF", io.EOF, "eof"},
		{"truncated", io.ErrUnexpectedEOF, "truncated"},
		{"auth-protocol", socks5.ErrAuthProtocol, "auth_protocol"},
		{"auth-rejected", socks5.ErrAuthRejected, "auth_rejected"},
		{"auth-limited", socks5.ErrAuthLimited, "auth_limited"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Reason(tc.err); got != tc.want {
				t.Fatalf("Reason()=%q, want %q", got, tc.want)
			}
		})
	}
}

func TestSOCKSVersionFailureRetainsWARNAndStage(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	Failure(logger, "socks", fmt.Errorf("handshake: %w", socks5.ErrNotSOCKS5))
	decoder := json.NewDecoder(&output)
	var failed, diagnostic map[string]any
	if err := decoder.Decode(&failed); err != nil {
		t.Fatal(err)
	}
	if failed["level"] != "WARN" || failed["msg"] != "failed" || failed["stage"] != "socks" || failed["close_reason"] != "socks_protocol" {
		t.Fatalf("failure level or classification changed: %v", failed)
	}
	if err := decoder.Decode(&diagnostic); err != nil {
		t.Fatal(err)
	}
	if diagnostic["level"] != "DEBUG" || diagnostic["error"] != "handshake: not SOCKS5" {
		t.Fatalf("fixed diagnostic lost: %v", diagnostic)
	}
	if err := decoder.Decode(&diagnostic); !errors.Is(err, io.EOF) {
		t.Fatalf("unexpected additional failure event: %v", err)
	}
}
