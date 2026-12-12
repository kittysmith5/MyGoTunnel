package utlsconn

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"mygotunnel/internal/tunnel"
)

func TestTunnelIDMatchesStandardTLSAndIsUnique(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, tunnel.ConnectionID(r.TLS.ExportKeyingMaterial))
	}))
	defer server.Close()
	pin := sha256.Sum256(server.Certificate().Raw)
	seen := make(map[string]bool)
	for range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := Dial(ctx, server.Listener.Addr().String(), "localhost", hex.EncodeToString(pin[:]))
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		id := ConnectionID(conn)
		_, err = io.WriteString(conn, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		response, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		conn.Close()
		if err != nil || len(id) != 24 || string(body) != id || seen[id] {
			t.Fatalf("exporter mismatch or repeated ID: client=%q server=%q error=%v", id, body, err)
		}
		seen[id] = true
	}
}
