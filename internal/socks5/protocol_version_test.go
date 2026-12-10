package socks5

import (
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestGreetingVersionHasFixedIdentityAndNoResponse(t *testing.T) {
	for _, version := range []byte{0, 4, 'G', 255} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			server, client := net.Pipe()
			defer client.Close()
			done := make(chan error, 1)
			go func() {
				err := Handshake(server)
				server.Close()
				done <- err
			}()
			if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := client.Write([]byte{version, 1}); err != nil {
				t.Fatal(err)
			}
			var response [1]byte
			if n, err := client.Read(response[:]); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("unexpected response to invalid version: n=%d err=%v", n, err)
			}
			if err := <-done; !errors.Is(err, ErrNotSOCKS5) || err.Error() != "not SOCKS5" {
				t.Fatalf("version error lost stable identity or text: %v", err)
			}
		})
	}
}

func TestIncompleteGreetingIsStillTransportEOF(t *testing.T) {
	for _, prefix := range [][]byte{nil, {4}, {5}} {
		t.Run(fmt.Sprintf("%x", prefix), func(t *testing.T) {
			server, client := net.Pipe()
			defer server.Close()
			go func() {
				client.Write(prefix)
				client.Close()
			}()
			err := Handshake(server)
			if !errors.Is(err, io.EOF) || errors.Is(err, ErrNotSOCKS5) {
				t.Fatalf("incomplete greeting misclassified: %v", err)
			}
		})
	}
}
