package logging

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestAlphaSetupMetricsRemainSeparateFromLegacyTotals(t *testing.T) {
	var b bytes.Buffer
	l, err := New(&b, Options{Component: "client", Format: FormatText})
	if err != nil {
		t.Fatal(err)
	}
	l.Info("ready", "node_dns_duration", time.Millisecond, "node_tcp_duration", 2*time.Millisecond,
		"pool_entry_age", time.Second, "pool_fallback_reason", "ack_timeout",
		"handshake_queue_duration", 3*time.Millisecond, "foreground_setup_duration", 4*time.Millisecond,
		"background_auth_duration", 5*time.Millisecond, "dns_fallback_count", 1)
	for _, want := range []string{"node_dns=1ms", "node_tcp=2ms", "pool_age=1000ms", "fallback_reason=ack_timeout", "hwait=3ms", "foreground=4ms", "background_auth=5ms", "dns_fallback=1"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("missing %q in %s", want, b.String())
		}
	}
}
