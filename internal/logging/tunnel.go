package logging

import (
	"log/slog"
	"time"

	"mygotunnel/internal/relay"
)

// LogTunnelResult records transfer totals and distinguishes a clean close from
// a relay failure without exposing protocol payloads.
func LogTunnelResult(logger *slog.Logger, result relay.Result, startedAt time.Time, endpointNames ...string) {
	attributes := []any{
		"upload_bytes", result.AToB.Bytes,
		"download_bytes", result.BToA.Bytes,
		"duration", time.Since(startedAt),
	}

	if result.AToB.FirstByteSeen {
		attributes = append(attributes, "first_up_duration", result.AToB.FirstByteDuration)
	}
	if result.BToA.FirstByteSeen {
		attributes = append(attributes, "first_down_duration", result.BToA.FirstByteDuration)
	}

	d := result.Tunnel
	if d.FirstWriteAttempted {
		attributes = append(attributes, "tunnel_first_write_duration", d.FirstWriteDuration, "tunnel_first_write_bytes", d.FirstWriteBytes, "tunnel_first_write_failed", d.FirstWriteFailed)
	}
	if d.TCPInfoAvailable {
		attributes = append(attributes, "tunnel_tcp_retransmissions", d.Retransmissions, "tunnel_tcp_rtt", d.RTT, "tunnel_tcp_unacked", d.Unacked, "tunnel_tcp_sampled_on_first_read", d.SampledOnFirstRead)
	}

	if result.Err != nil {
		phase := result.FailurePhase
		if phase == "" {
			phase = "copy"
		}
		attributes = append(attributes, "failure_phase", phase)
		fault := result.Fault
		endpoint := "unknown"
		if len(endpointNames) >= 2 {
			switch fault.Endpoint {
			case "a":
				endpoint = endpointNames[0]
			case "b":
				endpoint = endpointNames[1]
			}
		}
		if fault.Operation == "" {
			fault.Operation = "unknown"
		}
		attributes = append(attributes, "error_operation", fault.Operation, "error_endpoint", endpoint)
		if fault.Errno != 0 {
			attributes = append(attributes, "error_errno", fault.Errno)
		}
		if fault.LocalAddr != "" {
			attributes = append(attributes, "error_local_addr", fault.LocalAddr, "error_remote_addr", fault.RemoteAddr)
		}
		Failure(logger, result.FailureDirection, result.Err, attributes...)
		return
	}

	logger.Info("closed", append(attributes, "close_reason", "eof")...)
}

// FirstDataObserver logs at most two events per TCP relay, without payloads.
func FirstDataObserver(logger *slog.Logger) func(string, time.Duration) {
	return func(direction string, elapsed time.Duration) {
		logger.Debug("first_data", "direction", direction, "first_data_duration", elapsed)
	}
}
