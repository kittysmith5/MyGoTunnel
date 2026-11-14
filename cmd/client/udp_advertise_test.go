package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"mygotunnel/internal/config"
	"mygotunnel/internal/datagram"
	"mygotunnel/internal/socks5"
)

func freeUDPAdvertisementPort(t *testing.T) int {
	t.Helper()
	socket := testUDPSocket(t, "127.0.0.1")
	port := socket.LocalAddr().(*net.UDPAddr).Port
	socket.Close()
	return port
}

func TestUDPAssociateAdvertisesHostWithoutChangingBoundSocketOrSource(t *testing.T) {
	for _, tc := range []struct {
		name string
		host string
		atyp byte
		want string
	}{
		{"default", "", 1, "127.0.0.1"},
		{"ipv4", "203.0.113.7", 1, "203.0.113.7"},
		{"ipv6", "2001:db8::7", 4, "2001:db8::7"},
		{"dynamic-domain", "relay.example.invalid", 3, "relay.example.invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resources := datagram.NewResources(2, 1<<20)
			defer resources.Close()
			cfg := &config.ClientConfig{UDPAdvertiseHost: tc.host}
			if tc.host != "" {
				port := freeUDPAdvertisementPort(t)
				cfg.UDPRelayPortMin, cfg.UDPRelayPortMax = port, port
			}
			session := newUDPAssociationTestConfig(t, socks5.Request{Command: 3, Address: "0.0.0.0"}, 0,
				func(context.Context, string) ([]net.IPAddr, error) {
					t.Error("advertised DDNS host was unexpectedly resolved")
					return nil, nil
				}, cfg, resources)
			if session.advertisedHost != tc.want || session.advertisedType != tc.atyp || session.advertisedPort == 0 {
				t.Fatalf("advertisement = %s/%d/%d", session.advertisedHost, session.advertisedPort, session.advertisedType)
			}
			if tc.host != "" && int(session.advertisedPort) != cfg.UDPRelayPortMin {
				t.Fatal("reply did not advertise the port actually bound in the configured range")
			}
			foreign := testUDPSocket(t, "127.0.0.2")
			packet := socks5.BuildUDPDatagram(socks5.UDPDatagram{Host: "target.example.invalid", Port: 53}, []byte("probe"))
			if _, err := foreign.WriteToUDP(packet, session.relay); err != nil {
				t.Fatal(err)
			}
			foreign.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
			if _, _, err := foreign.ReadFromUDP(make([]byte, 200)); err == nil {
				t.Fatal("public advertisement relaxed the authenticated source boundary")
			}
			sender := testUDPSocket(t, "127.0.0.1")
			if _, err := sender.WriteToUDP(packet, session.relay); err != nil {
				t.Fatal(err)
			}
			sender.SetReadDeadline(time.Now().Add(time.Second))
			got := make([]byte, 200)
			if n, _, err := sender.ReadFromUDP(got); err != nil || !bytes.Equal(got[:n], packet) {
				t.Fatalf("local relay stopped forwarding after advertisement: %v", err)
			}
			session.control.Close()
			select {
			case <-session.done:
			case <-time.After(time.Second):
				t.Fatal("control close did not terminate association")
			}
			stats := resources.Stats()
			if stats.Sockets != 0 || stats.BufferBytes != stats.CachedBytes || stats.ResidentBytes != 0 {
				t.Fatalf("advertised association leaked managed resources: %+v", stats)
			}
			if tc.host != "" {
				rebound, err := listenUDPRelay(net.IPv4(127, 0, 0, 1), cfg)
				if err != nil {
					t.Fatalf("advertised relay port was not returned after control close: %v", err)
				}
				rebound.Close()
			}
		})
	}
}

func TestUDPAssociateRejectsInvalidAdvertisementBeforeRemoteDial(t *testing.T) {
	for _, cfg := range []config.ClientConfig{
		{UDPAdvertiseHost: "relay.example.invalid"},
		{UDPAdvertiseHost: "relay.invalid:20000", UDPRelayPortMin: 20000, UDPRelayPortMax: 20001},
	} {
		newUDPAssociationTestConfig(t, socks5.Request{Command: 3, Address: "0.0.0.0"}, 1, nil, &cfg)
	}
}

func TestReplyUDPRelayDomainCompletesShortWrites(t *testing.T) {
	conn := &shortUDPReplyConn{}
	if err := replyUDPRelay(conn, &net.UDPAddr{Port: 12345}, "relay.example.invalid"); err != nil {
		t.Fatal(err)
	}
	want := append([]byte{5, 0, 0, 3, 21}, []byte("relay.example.invalid")...)
	want = append(want, 0x30, 0x39)
	if !bytes.Equal(conn.Bytes(), want) {
		t.Fatalf("short reply writes lost data: %x", conn.Bytes())
	}
	conn = &shortUDPReplyConn{zero: true}
	if err := replyUDPRelay(conn, &net.UDPAddr{Port: 12345}, "relay.example.invalid"); err != io.ErrShortWrite {
		t.Fatalf("zero short write = %v", err)
	}
}

type shortUDPReplyConn struct {
	net.Conn
	bytes.Buffer
	zero bool
}

func (c *shortUDPReplyConn) Read(p []byte) (int, error) { return c.Buffer.Read(p) }

func (c *shortUDPReplyConn) Write(p []byte) (int, error) {
	if c.zero {
		return 0, nil
	}
	if len(p) > 2 {
		p = p[:2]
	}
	return c.Buffer.Write(p)
}
