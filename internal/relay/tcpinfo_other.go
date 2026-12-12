//go:build !linux

package relay

import "net"

func tcpSnapshot(net.Conn) tcpSample { return tcpSample{} }
