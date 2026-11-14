package config

import (
	"errors"
	"mygotunnel/internal/dialmetrics"
	"time"
)

// DNSRecoveryConfig is deliberately opt-in: no public resolver is contacted
// unless the operator supplies one. It is local server policy, not connection-code
// or client configuration, and is not changed by certificate hot rotation.
type DNSRecoveryConfig struct {
	DNSFallbackServers []string `json:"dns_fallback_servers,omitempty"`
	DNSStageTimeoutMS  int      `json:"dns_stage_timeout_ms,omitempty"`
}

func (c DNSRecoveryConfig) Validate() error {
	if c.DNSStageTimeoutMS < 0 || c.DNSStageTimeoutMS > 10000 {
		return errors.New("DNS stage timeout must be between 100 and 10000 milliseconds")
	}
	return dialmetrics.ValidateOptions(c.DialOptions())
}

func (c DNSRecoveryConfig) DialOptions() dialmetrics.Options {
	return dialmetrics.Options{
		FallbackServers: append([]string(nil), c.DNSFallbackServers...),
		DNSStageTimeout: time.Duration(c.DNSStageTimeoutMS) * time.Millisecond,
	}
}
