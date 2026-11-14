package main

import (
	"errors"
	"net"
	"syscall"
	"time"

	"mygotunnel/internal/tunnel"
)

func preparedAuthDuration(prepared bool, auth time.Duration) time.Duration {
	if prepared {
		return auth
	}
	return 0
}

// Infer the family only from an actual connection or a typed failed attempt.
// DNS errors have no selected target family and must remain "tcp", not tcp4.
func targetDialLogAttrs(conn net.Conn, err error) []any {
	network := "tcp"
	var addr net.Addr
	if conn != nil {
		addr = conn.RemoteAddr()
	} else {
		var op *net.OpError
		if errors.As(err, &op) {
			addr = op.Addr
		}
	}
	if a, ok := addr.(*net.TCPAddr); ok && a.IP != nil {
		if a.IP.To4() != nil {
			network = "tcp4"
		} else if a.IP.To16() != nil {
			network = "tcp6"
		}
	}
	attrs := []any{"target_network", network}
	if err != nil {
		attrs = append(attrs, "target_error_code", tunnel.ClassifyTargetError(err).Code)
		var errno syscall.Errno
		if errors.As(err, &errno) {
			attrs = append(attrs, "error_errno", int(errno))
		}
	}
	return attrs
}
