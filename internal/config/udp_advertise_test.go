package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUDPAdvertiseHostValidation(t *testing.T) {
	for _, host := range []string{"", "203.0.113.7", "127.0.0.1", "2001:db8::7", "relay.example.invalid", "relay.example.invalid.", "xn--bcher-kva.example"} {
		if err := ValidateUDPAdvertiseHost(host); err != nil {
			t.Errorf("valid host %q: %v", host, err)
		}
	}
	for _, host := range []string{"0.0.0.0", "::", "::ffff:0.0.0.0", "224.0.0.1", "ff02::1", "::ffff:224.0.0.1", "255.255.255.255", "::ffff:255.255.255.255", "fe80::1%eth0", "[2001:db8::1]", "relay.invalid:20000", "https://relay.invalid", "user@relay.invalid", " relay.invalid", "relay.invalid\n", "a\x00b", "a..b", "-a.invalid", "a-.invalid", "a_b.invalid", "例子.invalid", ".", strings.Repeat("a", 64) + ".invalid", strings.Repeat("a.", 127), "999.1.1.1"} {
		if err := ValidateUDPAdvertiseHost(host); err == nil {
			t.Errorf("invalid host %q accepted", host)
		}
	}
}

func TestUDPAdvertisementRequiresExplicitRelayRange(t *testing.T) {
	for _, cfg := range []ClientConfig{
		{UDPAdvertiseHost: "relay.example.invalid"},
		{UDPAdvertiseHost: "relay.example.invalid", UDPRelayPortMin: 20000},
		{UDPAdvertiseHost: "203.0.113.1", UDPRelayPortMin: 20000, UDPRelayPortMax: 21024},
		{UDPAdvertiseHost: "relay.invalid:20000", UDPRelayPortMin: 20000, UDPRelayPortMax: 20001},
	} {
		if err := cfg.ValidateUDPAdvertisement(); err == nil {
			t.Fatal("invalid advertisement configuration accepted")
		}
	}
	for _, cfg := range []ClientConfig{{}, {UDPAdvertiseHost: "relay.example.invalid", UDPRelayPortMin: 20000, UDPRelayPortMax: 21023}} {
		if err := cfg.ValidateUDPAdvertisement(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoadClientUDPAdvertisementValidation(t *testing.T) {
	for _, valid := range []bool{false, true} {
		body := map[string]any{"remote_addr": "server.example:443", "auth_token": "test", "udp_advertise_host": "relay.example.invalid"}
		if valid {
			body["udp_relay_port_min"], body["udp_relay_port_max"] = 20000, 20015
		}
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "client.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadClientConfig(path)
		if (err == nil) != valid {
			t.Fatalf("valid=%v, err=%v", valid, err)
		}
		if valid && cfg.UDPAdvertiseHost != "relay.example.invalid" {
			t.Fatal("advertisement was not loaded")
		}
	}
}
