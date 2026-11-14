package main

import (
	"bufio"
	"context"
	"log/slog"
	"net"
	"time"

	"mygotunnel/internal/config"
	"mygotunnel/internal/datagram"
	"mygotunnel/internal/dialmetrics"
	"mygotunnel/internal/logging"
)

func handleUDPTunnelWithPolicy(conn net.Conn, reader *bufio.Reader, logger *slog.Logger, started, foreground time.Time, idle time.Duration, release func(), cfg *config.ServerConfig, policy dialmetrics.Options, resources ...*datagram.Resources) {
	dialer := &net.Dialer{}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		began := time.Now()
		target, timings, err := dialmetrics.DialWithOptions(ctx, dialer, network, address, policy)
		// One event per target dial at DEBUG, never per datagram or payload.
		attrs := []any{"target_addr", address, "dns_duration", timings.DNS,
			"target_dial_duration", time.Since(began), "dns_retry_count", timings.DNSRetries,
			"dns_fallback_count", timings.DNSFallbacks, "dial_succeeded", err == nil}
		if err != nil {
			attrs = append(attrs, "close_reason", logging.Reason(err))
		}
		logger.Debug("udp_target_dial", attrs...)
		return target, err
	}
	handleUDPTunnelWithDialStarted(conn, reader, logger, started, foreground, idle, release, cfg.UDPQueueConfig, dial, resources...)
}
