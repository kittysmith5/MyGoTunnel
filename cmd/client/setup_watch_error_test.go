package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"mygotunnel/internal/config"
	"mygotunnel/internal/tunnel"
)

// Only the restore in setupwatch.Stop fails. Interrupting the pending read
// still works, and the independent write direction can carry a SOCKS failure.
type restoreSetupDeadlineConn struct {
	net.Conn
	readDeadlines int
}

func (c *restoreSetupDeadlineConn) SetReadDeadline(deadline time.Time) error {
	c.readDeadlines++
	if c.readDeadlines == 2 {
		return net.ErrClosed
	}
	return c.Conn.SetReadDeadline(deadline)
}

func TestSetupWatchCleanupPreservesResultAndCancellation(t *testing.T) {
	certSource := httptest.NewTLSServer(nil)
	cert := certSource.TLS.Certificates[0]
	certSource.Close()
	pin := sha256.Sum256(cert.Certificate[0])
	for _, tc := range []struct {
		name         string
		remoteReply  string
		cancelParent bool
		replyCode    byte
		reason       string
		secondary    bool
	}{
		{"refused", "ERR REFUSED\n", false, 5, "refused", true},
		{"successful-session-cleanup-fails", "OK\n", false, 1, "closed", false},
		{"parent-canceled", "", true, 1, "canceled", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			remoteDone := make(chan error, 1)
			remoteExited := make(chan struct{})
			remoteClosed := make(chan struct{})
			go func() {
				defer close(remoteExited)
				conn, err := listener.Accept()
				if err != nil {
					remoteDone <- err
					return
				}
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.(*tls.Conn).NetConn().Close() })
				defer stop()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				reader := bufio.NewReader(conn)
				for range 2 {
					if _, err := tunnel.ReadLine(reader); err != nil {
						remoteDone <- err
						return
					}
				}
				if tc.cancelParent {
					cancel()
				} else if _, err = io.WriteString(conn, "OK\n"+tc.remoteReply); err != nil {
					remoteDone <- err
					return
				}
				// A successful remote setup is still unusable after watcher cleanup
				// failed. The frontend must close it without entering relay.
				_, err = reader.ReadByte()
				var timeout net.Error
				if err == nil {
					err = io.ErrNoProgress
				} else if err == io.EOF {
					err = nil
				} else if !errors.As(err, &timeout) || !timeout.Timeout() {
					// Reset/closed transport errors are also proof of closure.
					err = nil
				}
				if err == nil {
					close(remoteClosed)
				}
				remoteDone <- err
			}()
			front, app := net.Pipe()
			wrapped := &restoreSetupDeadlineConn{Conn: front}
			var logs bytes.Buffer
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				handleClientContext(ctx, wrapped, &config.ClientConfig{RemoteAddr: listener.Addr().String(), AuthToken: "watch-cleanup-test", CertificateFingerprint: hex.EncodeToString(pin[:])},
					slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})), func() {})
			}()
			t.Cleanup(func() {
				cancel()
				app.Close()
				listener.Close()
				select {
				case <-finished:
				case <-time.After(time.Second):
					t.Error("frontend handler leaked")
				}
				select {
				case <-remoteExited:
				case <-time.After(time.Second):
					t.Error("remote handler leaked")
				}
			})
			if err := app.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := app.Write([]byte{5, 1, 0}); err != nil {
				t.Fatal(err)
			}
			var method [2]byte
			if _, err := io.ReadFull(app, method[:]); err != nil || method != [2]byte{5, 0} {
				t.Fatalf("SOCKS method = %v, %v", method, err)
			}
			if _, err := app.Write([]byte{5, 1, 0, 1, 192, 0, 2, 1, 1, 187}); err != nil {
				t.Fatal(err)
			}
			var reply [10]byte
			if _, err := io.ReadFull(app, reply[:]); err != nil || reply[0] != 5 || reply[1] != tc.replyCode {
				t.Fatalf("SOCKS reply = %v, %v, want code %d", reply, err, tc.replyCode)
			}
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("frontend did not finish")
			}
			if wrapped.readDeadlines != 2 {
				t.Fatalf("restore failure was not exercised: calls=%d", wrapped.readDeadlines)
			}
			select {
			case err := <-remoteDone:
				if err != nil {
					t.Fatalf("remote did not observe transport closure: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("remote handler did not finish")
			}
			select {
			case <-remoteClosed:
			default:
				t.Fatal("remote session was not closed")
			}
			decoder := json.NewDecoder(bytes.NewReader(logs.Bytes()))
			failures := 0
			for {
				var row map[string]any
				if err := decoder.Decode(&row); err == io.EOF {
					break
				} else if err != nil {
					t.Fatal(err)
				}
				if row["msg"] == "ready" {
					t.Fatal("unusable session was handed to relay")
				}
				if row["msg"] != "failed" {
					continue
				}
				failures++
				if row["close_reason"] != tc.reason {
					t.Fatalf("root cause overwritten: %v", row)
				}
				if tc.secondary && row["setup_watch_close_reason"] != "closed" {
					t.Fatalf("secondary cleanup reason missing: %v", row)
				}
			}
			if failures != 1 {
				t.Fatalf("want one root failure, got %d", failures)
			}
		})
	}
}
