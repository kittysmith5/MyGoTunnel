package main

import (
	"strings"
	"testing"
	"time"

	"mygotunnel/internal/socks5"
)

func TestUnusedUDPAssociationReportsDeclarationMismatchWithoutChangingFilter(t *testing.T) {
	s := newUDPAssociationTest(t, socks5.Request{Command: 3, Address: "192.0.2.60", Port: 3478})
	_ = s.control.Close()
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("association did not stop")
	}
	for _, field := range []string{"udp_source_tcp_peer_ip_allowed=false", "udp_source_policy=strict", "udp_source_allowed_ips=192.0.2.60", "udp_source_allowed_port=3478", "udp_relay_advertisement=control_local", "udp_relay_port_range_configured=false", "udp_tunnel_read_frames=0", "udp_tunnel_write_bytes=0", "received_datagrams=0"} {
		if !strings.Contains(s.logs.String(), field) {
			t.Fatalf("missing %s: %s", field, s.logs.String())
		}
	}
}

func TestUDPPartialTLSFrameProgressReachesEndLog(t *testing.T) {
	s := newUDPAssociationTest(t, socks5.Request{Command: 3, Address: "0.0.0.0"})
	if err := s.remote.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	// A valid frame length with an incomplete body must keep its concrete
	// truncation error and expose progress after all association workers exit.
	if _, err := s.remote.Write([]byte{0x80, 0, 'a', 'b'}); err != nil {
		t.Fatal(err)
	}
	_ = s.remote.Close()
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		t.Fatal("partial frame did not stop association")
	}
	for _, field := range []string{"udp_source_tcp_peer_ip_allowed=true", "close_reason=truncated", "udp_tunnel_read_frames=0", "udp_tunnel_read_state=body", "udp_tunnel_read_prefix_bytes=2", "udp_tunnel_read_declared_bytes=32768", "udp_tunnel_read_partial_bytes=2"} {
		if !strings.Contains(s.logs.String(), field) {
			t.Fatalf("missing %s: %s", field, s.logs.String())
		}
	}
}
