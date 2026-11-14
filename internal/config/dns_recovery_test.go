package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadServerDNSRecoveryPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy DNSRecoveryConfig
		valid  bool
	}{
		{"disabled", DNSRecoveryConfig{}, true},
		{"enabled-default-timeout", DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.53:53"}}, true},
		{"enabled-explicit-timeout", DNSRecoveryConfig{DNSFallbackServers: []string{"[2001:db8::53]:53"}, DNSStageTimeoutMS: 500}, true},
		{"reject-hostname", DNSRecoveryConfig{DNSFallbackServers: []string{"resolver.invalid:53"}}, false},
		{"reject-timeout-only", DNSRecoveryConfig{DNSStageTimeoutMS: 500}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(ServerConfig{AuthToken: "dns-config-test", DNSRecoveryConfig: tc.policy})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "server.json")
			if err := os.WriteFile(path, body, 0600); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadServerConfig(path)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v error=%v", tc.valid, err)
			}
			if tc.valid && (loaded.DNSStageTimeoutMS != tc.policy.DNSStageTimeoutMS || strings.Join(loaded.DNSFallbackServers, ",") != strings.Join(tc.policy.DNSFallbackServers, ",")) {
				t.Fatal("DNS policy was not loaded unchanged")
			}
		})
	}
}

func TestDNSRecoveryValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  DNSRecoveryConfig
		ok   bool
	}{
		{"disabled", DNSRecoveryConfig{}, true},
		{"ipv4", DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.53:53"}}, true},
		{"ipv6", DNSRecoveryConfig{DNSFallbackServers: []string{"[2001:db8::53]:5353"}, DNSStageTimeoutMS: 100}, true},
		{"timeout-without-resolver", DNSRecoveryConfig{DNSStageTimeoutMS: 100}, false},
		{"negative-timeout", DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.53:53"}, DNSStageTimeoutMS: -1}, false},
		{"too-short", DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.53:53"}, DNSStageTimeoutMS: 99}, false},
		{"too-long", DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.53:53"}, DNSStageTimeoutMS: 10001}, false},
		{"host-bootstrap", DNSRecoveryConfig{DNSFallbackServers: []string{"resolver.invalid:53"}}, false},
		{"URL", DNSRecoveryConfig{DNSFallbackServers: []string{"https://resolver.invalid/dns-query"}}, false},
		{"no-port", DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.53"}}, false},
		{"port-zero", DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.53:0"}}, false},
		{"named-port", DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.53:domain"}}, false},
		{"plus-port", DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.53:+53"}}, false},
		{"out-of-range", DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.53:65536"}}, false},
		{"duplicate", DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.53:53", "192.0.2.53:053"}}, false},
		{"too-many", DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53", "192.0.2.4:53", "192.0.2.5:53"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if (err == nil) != tc.ok {
				t.Fatalf("Validate()=%v, want valid=%v", err, tc.ok)
			}
			if err != nil && strings.Contains(err.Error(), "resolver.invalid") {
				t.Fatal("validation error disclosed supplied resolver value")
			}
		})
	}
}

func TestDNSRecoveryOptionsCopyServers(t *testing.T) {
	cfg := DNSRecoveryConfig{DNSFallbackServers: []string{"192.0.2.53:53"}}
	opts := cfg.DialOptions()
	opts.FallbackServers[0] = "192.0.2.54:53"
	if cfg.DNSFallbackServers[0] != "192.0.2.53:53" {
		t.Fatal("options retained mutable config slice")
	}
}
