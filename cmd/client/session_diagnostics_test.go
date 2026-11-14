package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"mygotunnel/internal/tunnel"
)

func TestPreparedFallbackPreservesAgeAndFixedCause(t *testing.T) {
	f := newPreparedACKFixture(t, false, true, func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := openPreparedACKTestCommand(ctx, f, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeUnusedRemote(session.Conn)
	if !session.PoolFallback || session.PoolFallbackStage != "ack" || session.PoolFallbackReason != "ack_timeout" {
		t.Fatalf("fallback diagnostic lost original cause: %+v", session)
	}
	if session.PoolEntryAge <= 0 || session.PoolLocalAddr == "" || session.PoolRemoteAddr == "" {
		t.Fatalf("failed pooled transport has no age/endpoint evidence: %+v", session)
	}
	if session.AckDuration < tunnel.PreparedAckTimeout-100*time.Millisecond {
		t.Fatalf("ACK budget was shortened: %v", session.AckDuration)
	}
	if f.ordinary.Load() != 1 {
		t.Fatalf("fallback replayed more than one unused setup: %d", f.ordinary.Load())
	}
}

func TestSuccessfulPreparedCommandReportsAgeWithoutFallbackCause(t *testing.T) {
	f := newPreparedACKFixture(t, false, true, func(conn net.Conn) { _, _ = io.WriteString(conn, "ACK\nOK\n"+preparedACKPayload) })
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	session, err := openPreparedACKTestCommand(ctx, f, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeUnusedRemote(session.Conn)
	if !session.PoolHit || session.PoolFallback || session.PoolFallbackReason != "" || session.PoolFallbackStage != "" || session.PoolEntryAge <= 0 {
		t.Fatalf("successful pool use mislabeled: %+v", session)
	}
	if session.Dial.TCPDuration != 0 || session.HandshakeWait != 0 || f.ordinary.Load() != 0 {
		t.Fatal("pool-hit unexpectedly opened or queued a new TLS transport")
	}
}
