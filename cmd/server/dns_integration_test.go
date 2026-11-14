package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"mygotunnel/internal/config"
	"mygotunnel/internal/dialmetrics"
	"mygotunnel/internal/socks5"
	"mygotunnel/internal/tunnel"
)

func TestServerPreparedDNSRecoveryWiring(t *testing.T) {
	const childEnv = "MYGOTUNNEL_DNS_WIRING_CHILD"
	if os.Getenv(childEnv) != "1" {
		// The production handlers use net.DefaultResolver. Isolate this override
		// from every other server test, including any future parallel tests.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServerPreparedDNSRecoveryWiring$", "-test.count=1")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated server DNS integration: %v\n%s", err, output)
		}
		return
	}

	primary := startWiringDNS(t, false)
	fallback := startWiringDNS(t, true)
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, primary.addr)
	}}
	// This process runs this test exactly once and exits. Do not restore the
	// global while the standard resolver's canceled DNS exchanges may unwind.
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("primary=%s queries=%v fallback=%s queries=%v", primary.addr, primary.snapshot(), fallback.addr, fallback.snapshot())
		}
	})

	policy, err := dialmetrics.PrepareOptions(dialmetrics.Options{FallbackServers: []string{fallback.addr}})
	if err != nil {
		t.Fatal(err)
	}
	poolOptions := &serverPoolOptions{dnsOptions: &policy}
	// Deliberately leave config recovery disabled: both paths must use the
	// process-prepared policy supplied through the real pool options.
	cfg := &config.ServerConfig{AuthToken: "dns-integration-token", UDPQueueConfig: config.UDPQueueConfig{UDPQueueMaxAgeMS: 5000}}
	before := *cfg
	serializedBefore, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("TCP", func(t *testing.T) {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		echoDone := make(chan struct{})
		go func() {
			defer close(echoDone)
			conn, err := listener.Accept()
			if err == nil {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
				_, _ = io.Copy(conn, conn)
			}
		}()
		t.Cleanup(func() { listener.Close(); <-echoDone })
		conn, reader := startWiringTunnel(t, cfg, poolOptions)
		_, port, _ := net.SplitHostPort(listener.Addr().String())
		if err := tunnel.SendConnect(conn, "tcp.wiring.test.:"+port); err != nil {
			t.Fatal(err)
		}
		readWiringOK(t, reader)
		payload := []byte("TCP through prepared DNS fallback")
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("TCP echo = %q, %v", got, err)
		}
	})

	t.Run("UDP", func(t *testing.T) {
		echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		echoDone := make(chan struct{})
		go func() {
			defer close(echoDone)
			buffer := make([]byte, 2048)
			for {
				n, peer, err := echo.ReadFrom(buffer)
				if err != nil {
					return
				}
				_, _ = echo.WriteTo(buffer[:n], peer)
			}
		}()
		t.Cleanup(func() { echo.Close(); <-echoDone })
		conn, reader := startWiringTunnel(t, cfg, poolOptions)
		if err := tunnel.SendUDPAssociate(conn); err != nil {
			t.Fatal(err)
		}
		readWiringOK(t, reader)
		_, portText, _ := net.SplitHostPort(echo.LocalAddr().String())
		port, _ := strconv.Atoi(portText)
		payload := []byte("UDP through prepared DNS fallback")
		request := socks5.BuildUDPDatagram(socks5.UDPDatagram{Host: "udp.wiring.test.", Port: uint16(port)}, payload)
		if err := tunnel.WriteDatagram(conn, request); err != nil {
			t.Fatal(err)
		}
		response, err := tunnel.ReadDatagram(reader)
		if err != nil {
			t.Fatal(err)
		}
		destination, got, err := socks5.ParseUDPDatagram(response)
		if err != nil || destination.Port != uint16(port) || !bytes.Equal(got, payload) {
			t.Fatalf("UDP echo = %#v, %q, %v", destination, got, err)
		}
	})
	for _, name := range []string{"tcp.wiring.test.", "udp.wiring.test."} {
		if !primary.saw(name) || !fallback.saw(name) {
			t.Errorf("%s did not traverse both the silent primary and configured fallback", name)
		}
	}
	serializedAfter, err := json.Marshal(cfg)
	if err != nil || !reflect.DeepEqual(cfg, &before) || !bytes.Equal(serializedBefore, serializedAfter) {
		t.Fatalf("DNS runtime state changed certificate-reload config equality: %v", err)
	}
}

func startWiringTunnel(t *testing.T, cfg *config.ServerConfig, poolOptions *serverPoolOptions) (net.Conn, *bufio.Reader) {
	t.Helper()
	server, client := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var logs bytes.Buffer
	go func() {
		defer close(done)
		logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		handleTunnelContext(ctx, server, cfg, logger, func() {}, poolOptions)
	}()
	t.Cleanup(func() {
		cancel()
		client.Close()
		select {
		case <-done:
			if t.Failed() {
				t.Log(logs.String())
			}
		case <-time.After(3 * time.Second):
			t.Error("server handler did not join after closing tunnel")
		}
	})
	if err := client.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.SendAuth(client, cfg.AuthToken); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	readWiringOK(t, reader)
	return client, reader
}

func readWiringOK(t *testing.T, reader *bufio.Reader) {
	t.Helper()
	if line, err := tunnel.ReadLine(reader); err != nil || line != "OK" {
		t.Fatalf("control response = %q, %v", line, err)
	}
}

type wiringDNS struct {
	addr  string
	mu    sync.Mutex
	names map[string]bool
}

func (d *wiringDNS) saw(name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.names[name]
}

func (d *wiringDNS) snapshot() map[string]bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	copy := make(map[string]bool, len(d.names))
	for name, seen := range d.names {
		copy[name] = seen
	}
	return copy
}

func startWiringDNS(t *testing.T, answer bool) *wiringDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &wiringDNS{addr: pc.LocalAddr().String(), names: make(map[string]bool)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 2048)
		for {
			n, peer, err := pc.ReadFrom(buffer)
			if err != nil {
				return
			}
			q := buffer[:n]
			pos := 12
			var labels []string
			for pos < len(q) && q[pos] != 0 {
				size := int(q[pos])
				pos++
				if pos+size > len(q) {
					break
				}
				labels = append(labels, string(q[pos:pos+size]))
				pos += size
			}
			pos++
			if pos+4 > len(q) {
				continue
			}
			d.mu.Lock()
			d.names[strings.Join(labels, ".")+"."] = true
			d.mu.Unlock()
			if !answer {
				continue
			}
			kind := binary.BigEndian.Uint16(q[pos : pos+2])
			response := append([]byte(nil), q[:pos+4]...)
			response[2], response[3] = 0x81, 0x80
			for i := 6; i < 12; i++ {
				response[i] = 0
			}
			if kind == 1 { // Return IPv4; the concurrent AAAA request gets NODATA.
				response[7] = 1
				response = append(response, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127, 0, 0, 1)
			}
			_, _ = pc.WriteTo(response, peer)
		}
	}()
	t.Cleanup(func() { pc.Close(); <-done })
	return d
}
