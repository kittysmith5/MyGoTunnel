package tunnel

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"mygotunnel/internal/datagram"
)

// DatagramReader reuses its length prefix and transfers a pooled packet to the
// caller. A resource rejection consumes the frame, keeping the stream aligned.
type DatagramReader struct {
	reader    *bufio.Reader
	resources *datagram.Resources
	size      [2]byte
	stats     DatagramReadStats
}

func NewDatagramReader(reader *bufio.Reader, resources *datagram.Resources) *DatagramReader {
	return &DatagramReader{reader: reader, resources: resources, stats: DatagramReadStats{State: "boundary"}}
}

func (r *DatagramReader) ReadPacket() (datagram.Packet, error) {
	r.stats.State = "prefix"
	r.stats.PrefixBytes, r.stats.DeclaredBytes, r.stats.BodyBytes = 0, 0, 0
	read, err := io.ReadFull(r.reader, r.size[:])
	r.stats.PrefixBytes = read
	if err != nil {
		if read == 0 && errors.Is(err, io.EOF) {
			r.stats.State = "boundary"
		}
		return datagram.Packet{}, err
	}
	n := int(binary.BigEndian.Uint16(r.size[:]))
	r.stats.DeclaredBytes = n
	if n == 0 || n > MaxDatagramSize {
		r.stats.State = "invalid"
		return datagram.Packet{}, fmt.Errorf("invalid UDP datagram size %d", n)
	}
	r.stats.State = "body"
	p, err := r.resources.Borrow(n)
	if err != nil {
		r.stats.State = "discard"
		discarded, discardErr := r.reader.Discard(n)
		r.stats.BodyBytes = discarded
		if discardErr != nil {
			if errors.Is(discardErr, io.EOF) {
				discardErr = io.ErrUnexpectedEOF
			}
			return datagram.Packet{}, discardErr
		}
		r.stats.ResourceDrops++
		r.complete(n)
		return datagram.Packet{}, err
	}
	read, err = io.ReadFull(r.reader, p.Data)
	r.stats.BodyBytes = read
	if err != nil {
		p.Release()
		// EOF is clean only before a frame's prefix. Once the length has
		// arrived, even a completely absent body is a truncated frame.
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return datagram.Packet{}, err
	}
	r.complete(n)
	return p, nil
}

type DatagramWriteStats struct {
	Calls, Errors, Timeouts uint64
	Bytes                   uint64 // Accepted by Conn.Write, including framing; not peer ACKs.
	MaxDuration             time.Duration
}

// DatagramWriter is single-writer. Each TLS Write has its own time limit;
// queue age and read/idle lifetimes are independent. On any error the caller
// must abort the association: a partially written frame cannot be skipped.
type DatagramWriter struct {
	conn    net.Conn
	timeout time.Duration
	stats   DatagramWriteStats
}

func NewDatagramWriter(conn net.Conn, timeout time.Duration) *DatagramWriter {
	return &DatagramWriter{conn: conn, timeout: timeout}
}

func (w *DatagramWriter) Write(p []byte) (int, error) {
	started := time.Now()
	err := w.conn.SetWriteDeadline(started.Add(w.timeout))
	var n int
	if err == nil {
		n, err = w.conn.Write(p)
	}
	if n > 0 {
		w.stats.Bytes += uint64(n)
	}
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err == nil {
		// TLS reads may themselves write protocol messages (e.g. KeyUpdate).
		// Do not leave an expired write deadline behind while the stream is idle.
		err = w.conn.SetWriteDeadline(time.Time{})
	}
	w.stats.Calls++
	w.stats.MaxDuration = max(w.stats.MaxDuration, time.Since(started))
	if err != nil {
		w.stats.Errors++
		var e net.Error
		if errors.As(err, &e) && e.Timeout() {
			w.stats.Timeouts++
		}
	}
	return n, err
}

// Stats is read after the writer worker has exited.
func (w *DatagramWriter) Stats() DatagramWriteStats { return w.stats }

// AbortDatagramConn interrupts I/O without waiting for a TLS close notification.
func AbortDatagramConn(conn net.Conn) {
	if wrapped, ok := conn.(interface{ NetConn() net.Conn }); ok {
		_ = wrapped.NetConn().Close()
	} else {
		_ = conn.Close()
	}
}
