package preconnect

import (
	"bufio"
	"context"
	"errors"
	"io"
	"mygotunnel/internal/config"
	"mygotunnel/internal/handshake"
	"mygotunnel/internal/tunnel"
	"mygotunnel/internal/utlsconn"
	"net"
	"sync/atomic"
	"time"
)

var ErrUnsupported = errors.New("server does not support preconnections")
var ErrBusy = errors.New("server preconnection capacity reached")

var errAckUnsupported = errors.New("server does not support prepared command acknowledgments")

// Entry is single-use. Taking it transfers Conn and the SAME Reader to caller.
type Entry struct {
	Conn        net.Conn
	Reader      *bufio.Reader
	DialTimings utlsconn.DialTimings
	CommandACK  bool
	done        chan struct{}
	guardErr    error
	expires     time.Time
	refreshAt   time.Time
	preparedAt  time.Time
}

// ReadyAge is time since preparation finished; zero means an entry was not
// published by a pool/preparer. The timestamp is immutable after publication.
func (e *Entry) ReadyAge() time.Duration {
	if e == nil || e.preparedAt.IsZero() {
		return 0
	}
	return max(0, time.Since(e.preparedAt))
}

func Prepare(ctx context.Context, cfg *config.ClientConfig) (entry *Entry, err error) {
	return prepare(ctx, cfg, false)
}

// NewPreparer scopes capability discovery to one configured pool. Old servers
// get one legacy retry after authenticated unsupported negotiation; that result
// is cached for a bounded interval, allowing subsequent server upgrades.
func NewPreparer(cfg *config.ClientConfig, schedulers ...*handshake.Scheduler) Factory {
	var legacyUntil atomic.Int64
	return func(ctx context.Context) (*Entry, error) {
		if len(schedulers) > 0 {
			ctx = handshake.WithScheduler(ctx, schedulers[0])
		}
		if time.Now().UnixNano() < legacyUntil.Load() {
			return Prepare(ctx, cfg)
		}
		entry, err := prepare(ctx, cfg, true)
		if errors.Is(err, errAckUnsupported) && ctx.Err() == nil {
			if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
				return nil, context.DeadlineExceeded
			}
			entry, err = Prepare(ctx, cfg)
		}
		// Only a successful legacy READY establishes a legacy capability cache.
		if err == nil && !entry.CommandACK {
			legacyUntil.Store(time.Now().Add(5 * time.Minute).UnixNano())
		}
		return entry, err
	}
}

func prepare(ctx context.Context, cfg *config.ClientConfig, ack bool) (entry *Entry, err error) {
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	scheduler := cfg.HandshakeScheduler
	if scheduler == nil {
		scheduler = handshake.FromContext(ctx)
	}
	release, _, err := scheduler.Acquire(dialCtx, true)
	if err != nil {
		cancel()
		return nil, err
	}
	defer release()
	conn, timings, err := utlsconn.DialWithOptions(dialCtx, cfg.RemoteAddr, cfg.SNI, cfg.CertificateFingerprint, utlsconn.Options{SessionCache: cfg.TLSSessionCache, TCPMSS: cfg.TCPMSS})
	cancel()
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, contextErr
		}
		return nil, err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		closeUnused(conn)
		close(interrupted)
	})
	defer func() {
		// A completed READY cannot transfer ownership while a cancellation
		// callback still owns the right to close this connection.
		if !stop() {
			<-interrupted
		}
		if contextErr := ctx.Err(); contextErr != nil {
			err = contextErr
		}
		if err != nil {
			entry = nil
			closeUnused(conn)
		}
	}()
	deadline := time.Now().Add(tunnel.ControlTimeout + tunnel.ControlReplyTimeout)
	if parent, ok := ctx.Deadline(); ok && parent.Before(deadline) {
		deadline = parent
	}
	if err = conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(conn)
	if ack {
		err = tunnel.SendPrepareWithAck(conn, cfg.AuthToken)
	} else {
		err = tunnel.SendPrepare(conn, cfg.AuthToken)
	}
	if err != nil {
		return nil, err
	}
	response, err := tunnel.ReadLine(reader)
	if err != nil {
		return nil, err
	}
	if response != "OK" {
		return nil, tunnel.ErrAuthRejected
	}
	release()
	response, err = tunnel.ReadLine(reader)
	if err != nil {
		// An old server closes after receiving its unknown PREPARE command.
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, contextErr
		}
		if errors.Is(err, context.Canceled) {
			return nil, err
		}
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return nil, err
		}
		if ack {
			if errors.Is(err, io.EOF) {
				return nil, errAckUnsupported
			}
			return nil, err
		}
		return nil, ErrUnsupported
	}
	if response == "BUSY" {
		return nil, ErrBusy
	}
	commandACK := ack && response == tunnel.PreparedAckReady
	if ack && response == "ERR" {
		return nil, errAckUnsupported
	}
	if response != "READY" && !commandACK {
		return nil, ErrUnsupported
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return &Entry{Conn: conn, Reader: reader, DialTimings: timings, CommandACK: commandACK, preparedAt: time.Now()}, nil
}

// Prepared connections have not carried application payload. Close the raw
// transport so TLS close_notify cannot delay cancellation, retirement or Take.
func closeUnused(conn net.Conn) {
	if conn == nil {
		return
	}
	if wrapped, ok := conn.(interface{ NetConn() net.Conn }); ok {
		conn = wrapped.NetConn()
	}
	_ = conn.Close()
}
