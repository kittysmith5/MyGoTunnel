//go:build !linux

package utlsconn

import (
	"errors"
	"syscall"
)

func mssControl(int) func(string, string, syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error {
		return errors.New("tcp_mss is supported only on Linux")
	}
}
