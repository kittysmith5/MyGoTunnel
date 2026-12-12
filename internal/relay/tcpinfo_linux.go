//go:build linux

package relay

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func tcpSnapshot(conn net.Conn) tcpSample {
	if wrapped, ok := conn.(interface{ NetConn() net.Conn }); ok {
		conn = wrapped.NetConn()
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return tcpSample{}
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return tcpSample{}
	}
	var info *unix.TCPInfo
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		info, sockErr = unix.GetsockoptTCPInfo(int(fd), syscall.IPPROTO_TCP, unix.TCP_INFO)
	})
	if err != nil || sockErr != nil {
		return tcpSample{}
	}
	return tcpSample{true, info.Total_retrans, info.Unacked, time.Duration(info.Rtt) * time.Microsecond}
}
