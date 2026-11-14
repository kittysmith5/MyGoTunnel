package main

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"mygotunnel/internal/handshake"
)

func TestInvalidHandshakeLimitsFailBeforeOpeningConfigOrListener(t *testing.T) {
	limits := handshake.Defaults()
	limits.Background = limits.Concurrent + 1
	err := runContext(context.Background(), 0, "missing-config.json", slog.New(slog.NewTextHandler(io.Discard, nil)), 1,
		clientOptions{maxConnections: 1, handshakes: &limits})
	if err == nil || !strings.Contains(err.Error(), "invalid TLS handshake limits") {
		t.Fatalf("unexpected validation result: %v", err)
	}
}
