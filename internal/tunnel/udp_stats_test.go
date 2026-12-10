package tunnel

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"mygotunnel/internal/datagram"
)

func TestDatagramReadProgressPreservesFramingAndErrors(t *testing.T) {
	for _, tc := range []struct {
		name, state            string
		wire                   []byte
		prefix, declared, body int
		resourceLimit          bool
		want                   error
	}{
		{"boundary", "boundary", nil, 0, 0, 0, false, io.EOF},
		{"prefix", "prefix", []byte{0}, 1, 0, 0, false, io.ErrUnexpectedEOF},
		{"missing body", "body", []byte{0, 5}, 2, 5, 0, false, io.ErrUnexpectedEOF},
		{"partial body", "body", []byte{0, 5, 'x', 'y'}, 2, 5, 2, false, io.ErrUnexpectedEOF},
		{"partial resource discard", "discard", []byte{0, 5, 'x'}, 2, 5, 1, true, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resources := datagram.NewResources(1, 512)
			defer resources.Close()
			var held datagram.Packet
			if tc.resourceLimit {
				held, _ = resources.Borrow(1)
			}
			reader := NewDatagramReader(bufio.NewReader(bytes.NewReader(tc.wire)), resources)
			packet, err := reader.ReadPacket()
			if !errors.Is(err, tc.want) {
				t.Fatalf("error=%v want=%v", err, tc.want)
			}
			packet.Release()
			held.Release()
			s := reader.Stats()
			if s.State != tc.state || s.PrefixBytes != tc.prefix || s.DeclaredBytes != tc.declared || s.BodyBytes != tc.body || s.Frames != 0 || s.Bytes != 0 || s.ResourceDrops != 0 {
				t.Fatalf("progress=%+v", s)
			}
			if r := resources.Stats(); r.BufferBytes != r.CachedBytes {
				t.Fatal("buffer owner leaked", r)
			}
		})
	}
}

func TestDatagramReadStatsIncludeResourceDiscardsWithoutDesynchronizing(t *testing.T) {
	resources := datagram.NewResources(1, 512)
	defer resources.Close()
	held, _ := resources.Borrow(1)
	var wire bytes.Buffer
	_ = WriteDatagram(&wire, []byte("drop"))
	_ = WriteDatagram(&wire, []byte("valid"))
	reader := NewDatagramReader(bufio.NewReader(&wire), resources)
	if _, err := reader.ReadPacket(); !errors.Is(err, datagram.ErrResourceLimit) {
		t.Fatal(err)
	}
	held.Release()
	packet, err := reader.ReadPacket()
	if err != nil || string(packet.Data) != "valid" {
		t.Fatalf("packet=%q error=%v", packet.Data, err)
	}
	packet.Release()
	if _, err := reader.ReadPacket(); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	s := reader.Stats()
	if s.Frames != 2 || s.Bytes != 9 || s.ResourceDrops != 1 || s.MaxFrameBytes != 5 || s.State != "boundary" || s.DeclaredBytes != 0 || s.BodyBytes != 0 {
		t.Fatalf("stats=%+v", s)
	}
}

func TestDatagramReadProgressOnInterruptedLargeBody(t *testing.T) {
	readerConn, writerConn := net.Pipe()
	defer readerConn.Close()
	defer writerConn.Close()
	if err := readerConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = writerConn.Write(append([]byte{0x80, 0}, bytes.Repeat([]byte{'x'}, 1234)...))
	}()
	resources := datagram.NewResources(1, 1<<20)
	defer resources.Close()
	reader := NewDatagramReader(bufio.NewReader(readerConn), resources)
	packet, err := reader.ReadPacket()
	packet.Release()
	var network net.Error
	if !errors.As(err, &network) || !network.Timeout() {
		t.Fatal("root timeout changed", err)
	}
	<-done
	s := reader.Stats()
	if s.State != "body" || s.PrefixBytes != 2 || s.DeclaredBytes != 32768 || s.BodyBytes != 1234 || s.Frames != 0 {
		t.Fatalf("stats=%+v", s)
	}
	if r := resources.Stats(); r.BufferBytes != r.CachedBytes {
		t.Fatal("partial body retained resources", r)
	}
}

type progressWriteConn struct {
	net.Conn
	n          int
	err        error
	restoreErr error
}

func (c progressWriteConn) Write(p []byte) (int, error) { return min(c.n, len(p)), c.err }
func (c progressWriteConn) SetWriteDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		return c.restoreErr
	}
	return nil
}

func TestDatagramWriteBytesIncludeAcceptedPartialWrites(t *testing.T) {
	for _, tc := range []struct {
		name   string
		conn   progressWriteConn
		bytes  uint64
		failed bool
	}{
		{"success", progressWriteConn{n: 5}, 5, false},
		{"partial error", progressWriteConn{n: 3, err: io.ErrClosedPipe}, 3, true},
		{"short write", progressWriteConn{n: 2}, 2, true},
		{"deadline restore", progressWriteConn{n: 5, restoreErr: net.ErrClosed}, 5, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writer := NewDatagramWriter(tc.conn, time.Second)
			_, err := writer.Write([]byte("frame"))
			if (err != nil) != tc.failed {
				t.Fatal(err)
			}
			s := writer.Stats()
			if s.Bytes != tc.bytes || s.Calls != 1 || (s.Errors != 0) != tc.failed {
				t.Fatalf("stats=%+v", s)
			}
		})
	}
}
