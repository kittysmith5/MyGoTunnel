package relay

import (
	"io"
	"net"
	"time"
)

type tcpSample struct {
	ok      bool
	retrans uint32
	unacked uint32
	rtt     time.Duration
}

type TunnelDiagnostics struct {
	FirstWriteAttempted bool
	FirstWriteDuration  time.Duration
	FirstWriteBytes     int
	FirstWriteFailed    bool
	TCPInfoAvailable    bool
	Retransmissions     uint32
	RTT                 time.Duration
	Unacked             uint32
	SampledOnFirstRead  bool
}

type tunnelObservation struct {
	conn                net.Conn
	baseline, firstRead tcpSample
	diagnostics         TunnelDiagnostics
}

func (o *tunnelObservation) finish() TunnelDiagnostics {
	d := o.diagnostics
	sample := o.firstRead
	d.SampledOnFirstRead = sample.ok
	if !sample.ok && o.baseline.ok {
		sample = tcpSnapshot(o.conn)
	}
	if o.baseline.ok && sample.ok {
		d.TCPInfoAvailable = true
		d.Retransmissions = sample.retrans - o.baseline.retrans
		d.RTT, d.Unacked = sample.rtt, sample.unacked
	}
	return d
}

// Observe the first Write accepted by the TLS connection. This measurement
// does not represent acknowledgement or delivery to the other endpoint.
type tunnelWriter struct {
	dst         io.Writer
	diagnostics *TunnelDiagnostics
}

func (w tunnelWriter) Write(p []byte) (int, error) {
	if w.diagnostics.FirstWriteAttempted || len(p) == 0 {
		return w.dst.Write(p)
	}
	started := time.Now()
	n, err := w.dst.Write(p)
	w.diagnostics.FirstWriteAttempted = true
	w.diagnostics.FirstWriteDuration = time.Since(started)
	w.diagnostics.FirstWriteBytes = n
	w.diagnostics.FirstWriteFailed = err != nil
	return n, err
}
