package dialmetrics

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http/httptrace"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testDNS struct {
	addr  string
	calls atomic.Int64
}

// mode may be silent, nxdomain, nodata, temporary or answer. This responder
// handles real resolver DNS packets, without installing any process/global DNS.
func startTestDNS(t *testing.T, mode string, ip net.IP) *testDNS {
	return startTestDNSNetwork(t, "udp4", mode, ip)
}

func startTestDNSNetwork(t *testing.T, network, mode string, ip net.IP) *testDNS {
	t.Helper()
	addr := "127.0.0.1:0"
	if network == "udp6" {
		addr = "[::1]:0"
	}
	pc, err := net.ListenPacket(network, addr)
	if err != nil {
		if network == "udp6" {
			t.Skip("IPv6 DNS loopback unavailable")
		}
		t.Fatal(err)
	}
	d := &testDNS{addr: pc.LocalAddr().String()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			d.calls.Add(1)
			if mode == "silent" || n < 17 {
				continue
			}
			q := append([]byte(nil), buf[:n]...)
			pos := 12
			for pos < len(q) && q[pos] != 0 {
				pos += 1 + int(q[pos])
			}
			pos++
			if pos+4 > len(q) {
				continue
			}
			kind := binary.BigEndian.Uint16(q[pos : pos+2])
			qEnd := pos + 4
			r := append([]byte(nil), q[:qEnd]...)
			r[2], r[3] = 0x81, 0x80
			for i := 6; i < 12; i++ {
				r[i] = 0
			}
			switch mode {
			case "nxdomain":
				r[3] |= 3
			case "temporary":
				r[3] |= 2
			case "answer", "delayed":
				if mode == "delayed" {
					time.Sleep(50 * time.Millisecond)
				}
				var payload []byte
				if kind == 1 {
					payload = ip.To4()
				} else if kind == 28 && ip.To4() == nil {
					payload = ip.To16()
				}
				if payload != nil {
					r[7] = 1
					r = append(r, 0xc0, 0x0c, byte(kind>>8), byte(kind), 0, 1, 0, 0, 0, 5, 0, byte(len(payload)))
					r = append(r, payload...)
				}
			}
			pc.WriteTo(r, peer)
		}
	}()
	t.Cleanup(func() { pc.Close(); <-done })
	return d
}

func (d *testDNS) resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, d.addr)
	}}
}

func testTCPListener(t *testing.T, network string) (net.Listener, string) {
	t.Helper()
	addr := "127.0.0.1:0"
	if network == "tcp6" {
		addr = "[::1]:0"
	}
	l, err := net.Listen(network, addr)
	if err != nil {
		if network == "tcp6" {
			t.Skip("IPv6 loopback unavailable")
		}
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	t.Cleanup(func() { l.Close(); <-done })
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return l, port
}

func TestRecoveryPrimarySilenceUsesFallback(t *testing.T) {
	_, port := testTCPListener(t, "tcp4")
	primary := startTestDNS(t, "silent", nil)
	fallback := startTestDNS(t, "answer", net.IPv4(127, 0, 0, 1))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := time.Now()
	c, timings, err := DialWithOptions(ctx, &net.Dialer{Resolver: primary.resolver(), Timeout: time.Second},
		"tcp4", "bounded.alpha.test.:"+port,
		Options{FallbackServers: []string{fallback.addr}, DNSStageTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("fallback did not recover: %v, timings=%+v", err, timings)
	}
	c.Close()
	if primary.calls.Load() == 0 || fallback.calls.Load() == 0 || timings.DNSRetries != 1 || timings.DNSFallbacks != 1 {
		t.Fatalf("primary=%d fallback=%d timings=%+v", primary.calls.Load(), fallback.calls.Load(), timings)
	}
	if elapsed := time.Since(started); elapsed >= 800*time.Millisecond || timings.DNS < 90*time.Millisecond || timings.TCP <= 0 {
		t.Fatalf("elapsed=%v timings=%+v", elapsed, timings)
	}
}

func TestRecoveryExplicitNegativeDoesNotUseFallback(t *testing.T) {
	for _, mode := range []string{"nxdomain", "nodata"} {
		t.Run(mode, func(t *testing.T) {
			primary := startTestDNS(t, mode, nil)
			fallback := startTestDNS(t, "answer", net.IPv4(127, 0, 0, 1))
			_, timings, err := DialWithOptions(context.Background(), &net.Dialer{Resolver: primary.resolver(), Timeout: time.Second},
				"tcp4", mode+".alpha.test.:443",
				Options{FallbackServers: []string{fallback.addr}, DNSStageTimeout: 100 * time.Millisecond})
			var dns *net.DNSError
			if !errors.As(err, &dns) || !dns.IsNotFound || fallback.calls.Load() != 0 || timings.DNSRetries != 0 || timings.DNSFallbacks != 0 {
				t.Fatalf("err=%v fallback=%d timings=%+v", err, fallback.calls.Load(), timings)
			}
		})
	}
}

func TestRecoveryTemporaryDNSUsesFallback(t *testing.T) {
	_, port := testTCPListener(t, "tcp4")
	primary := startTestDNS(t, "temporary", nil)
	fallback := startTestDNS(t, "answer", net.IPv4(127, 0, 0, 1))
	c, timings, err := DialWithOptions(context.Background(), &net.Dialer{Resolver: primary.resolver(), Timeout: time.Second},
		"tcp4", "temporary.alpha.test.:"+port,
		Options{FallbackServers: []string{fallback.addr}, DNSStageTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if timings.DNSFallbacks != 1 || timings.DNSRetries != 1 {
		t.Fatalf("%+v", timings)
	}
}

func TestRecoveryTCPFailureIsNotRetried(t *testing.T) {
	l, port := testTCPListener(t, "tcp4")
	l.Close()
	primary := startTestDNS(t, "answer", net.IPv4(127, 0, 0, 1))
	fallback := startTestDNS(t, "answer", net.IPv4(127, 0, 0, 1))
	_, timings, err := DialWithOptions(context.Background(), &net.Dialer{Resolver: primary.resolver(), Timeout: time.Second},
		"tcp4", "refused.alpha.test.:"+port,
		Options{FallbackServers: []string{fallback.addr}, DNSStageTimeout: 100 * time.Millisecond})
	if err == nil || fallback.calls.Load() != 0 || timings.DNSFallbacks != 0 || timings.DNSRetries != 0 {
		t.Fatalf("err=%v fallback=%d timings=%+v", err, fallback.calls.Load(), timings)
	}
}

func TestRecoveryAttemptsShareOriginalBudget(t *testing.T) {
	for _, useDeadline := range []bool{false, true} {
		t.Run(strconv.FormatBool(useDeadline), func(t *testing.T) {
			primary := startTestDNS(t, "silent", nil)
			fallback := startTestDNS(t, "silent", nil)
			unused := startTestDNS(t, "answer", net.IPv4(127, 0, 0, 1))
			dialer := &net.Dialer{Resolver: primary.resolver(), Timeout: 350 * time.Millisecond}
			if useDeadline {
				dialer.Timeout = time.Second
				dialer.Deadline = time.Now().Add(350 * time.Millisecond)
			}
			started := time.Now()
			_, timings, err := DialWithOptions(context.Background(), dialer, "tcp4", "budget.alpha.test.:443",
				Options{FallbackServers: []string{fallback.addr, unused.addr}, DNSStageTimeout: 200 * time.Millisecond})
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) >= 600*time.Millisecond ||
				timings.DNSFallbacks != 1 || timings.DNSRetries != 1 || unused.calls.Load() != 0 {
				t.Fatalf("elapsed=%v err=%v timings=%+v unused=%d", time.Since(started), err, timings, unused.calls.Load())
			}
		})
	}
}

func TestResolverFailoverDoesNotWaitForSameResolverBackoff(t *testing.T) {
	listener, port := testTCPListener(t, "tcp4")
	defer listener.Close()
	primary := startTestDNS(t, "silent", nil)
	fallback := startTestDNS(t, "answer", net.IPv4(127, 0, 0, 1))
	conn, timings, err := DialWithOptions(context.Background(),
		&net.Dialer{Resolver: primary.resolver(), Timeout: 375 * time.Millisecond},
		"tcp4", "fallback-no-backoff.alpha.test.:"+port,
		Options{FallbackServers: []string{fallback.addr}, DNSStageTimeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatalf("backup must be able to connect in the remaining budget: %v", err)
	}
	defer conn.Close()
	if timings.DNSFallbacks != 1 {
		t.Fatal(timings)
	}
}

func TestDNSDeadlinePreservesBothCauses(t *testing.T) {
	dns := &net.DNSError{Err: "query timed out", IsTimeout: true}
	err := preserveDNSDeadline(context.DeadlineExceeded, dns)
	var got *net.DNSError
	if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &got) || got != dns {
		t.Fatalf("lost DNS or deadline cause: %v", err)
	}
	if err := preserveDNSDeadline(context.Canceled, dns); err != context.Canceled {
		t.Fatalf("cancellation changed: %v", err)
	}
}

func TestRecoveryParentDeadlineDoesNotBecomeDNSStageTimeout(t *testing.T) {
	primary := startTestDNS(t, "silent", nil)
	fallback := startTestDNS(t, "silent", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	_, timings, err := DialWithOptions(ctx, &net.Dialer{Resolver: primary.resolver(), Timeout: time.Second},
		"tcp4", "parent.alpha.test.:443", Options{FallbackServers: []string{fallback.addr}, DNSStageTimeout: 100 * time.Millisecond})
	if !errors.Is(err, context.DeadlineExceeded) || timings.DNSFallbacks != 0 || fallback.calls.Load() != 0 {
		t.Fatalf("err=%v timings=%+v fallback=%d", err, timings, fallback.calls.Load())
	}
}

func TestRecoveryNoFallbackPreservesDNSBudget(t *testing.T) {
	primary := startTestDNS(t, "silent", nil)
	started := time.Now()
	_, timings, err := DialWithOptions(context.Background(), &net.Dialer{Resolver: primary.resolver(), Timeout: 250 * time.Millisecond},
		"tcp4", "legacy.alpha.test.:443", Options{})
	if err == nil || time.Since(started) < 200*time.Millisecond || timings.DNSFallbacks != 0 {
		t.Fatalf("elapsed=%v err=%v timings=%+v", time.Since(started), err, timings)
	}
}

func TestRecoveryIPv6AndConcurrentLookups(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			_, port := testTCPListener(t, network)
			ip := net.IPv4(127, 0, 0, 1)
			if network == "tcp6" {
				ip = net.ParseIP("::1")
			}
			primary := startTestDNS(t, "silent", nil)
			fallback := startTestDNS(t, "answer", ip)
			dialer := &net.Dialer{Resolver: primary.resolver(), Timeout: 2 * time.Second}
			var wg sync.WaitGroup
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					c, m, err := DialWithOptions(context.Background(), dialer, network, fmt.Sprintf("parallel-%d.alpha.test.:%s", i, port),
						Options{FallbackServers: []string{fallback.addr}, DNSStageTimeout: 100 * time.Millisecond})
					if err != nil {
						t.Errorf("%v", err)
						return
					}
					c.Close()
					if m.DNSFallbacks != 1 {
						t.Errorf("timings=%+v", m)
					}
				}(i)
			}
			wg.Wait()
		})
	}
}

func TestDNSPhaseFinishingIsConcurrentAndIdempotent(t *testing.T) {
	for i := 0; i < 200; i++ {
		var cancels atomic.Int32
		p := newDNSPhase(time.Nanosecond, func() { cancels.Add(1) })
		var wg sync.WaitGroup
		for j := 0; j < 3; j++ {
			wg.Add(1)
			go func() { defer wg.Done(); p.finish() }()
		}
		wg.Wait()
		before := cancels.Load()
		p.finish()
		if cancels.Load() != before || before > 1 {
			t.Fatal("finish did not join timeout callback")
		}
	}
}

func TestDNSStageDoesNotCancelTheFollowingTCPPhase(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	c, _, err := dialDNSBounded(context.Background(), func(ctx context.Context, _, _ string) (net.Conn, error) {
		trace := httptrace.ContextClientTrace(ctx)
		trace.DNSStart(httptrace.DNSStartInfo{Host: "fast.alpha.test"})
		trace.DNSDone(httptrace.DNSDoneInfo{})
		trace.ConnectStart("tcp", "127.0.0.1:443")
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(30 * time.Millisecond):
			return conn, nil
		}
	}, "tcp", "fast.alpha.test:443", 5*time.Millisecond)
	if err != nil || c != conn {
		t.Fatalf("TCP phase canceled after DNS finished: %v", err)
	}
}

func TestDNSStageExpiryClosesRacingSuccessfulConnection(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	c, _, err := dialDNSBounded(context.Background(), func(ctx context.Context, _, _ string) (net.Conn, error) {
		httptrace.ContextClientTrace(ctx).DNSStart(httptrace.DNSStartInfo{Host: "slow.alpha.test"})
		<-ctx.Done()
		return conn, nil
	}, "tcp", "slow.alpha.test:443", time.Millisecond)
	var dns *net.DNSError
	if c != nil || !errors.As(err, &dns) || !dns.IsTimeout {
		t.Fatalf("stale successful connection escaped: conn=%v err=%v", c, err)
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := peer.Read(make([]byte, 1)); e == nil {
		t.Fatal("returned connection was not closed")
	}
}

func TestPreparedOptionsPreserveConcurrentResolverCoalescing(t *testing.T) {
	_, port := testTCPListener(t, "tcp4")
	primary := startTestDNS(t, "silent", nil)
	fallback := startTestDNS(t, "delayed", net.IPv4(127, 0, 0, 1))
	options, err := PrepareOptions(Options{FallbackServers: []string{fallback.addr}, DNSStageTimeout: 250 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	dialer := &net.Dialer{Resolver: primary.resolver(), Timeout: 2 * time.Second}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			conn, timing, err := DialWithOptions(context.Background(), dialer, "tcp4", "coalesced.alpha.test.:"+port, options)
			if err != nil {
				t.Errorf("%v", err)
				return
			}
			conn.Close()
			if timing.DNSFallbacks != 1 {
				t.Errorf("timing=%+v", timing)
			}
		}()
	}
	close(start)
	wg.Wait()
	if n := fallback.calls.Load(); n > 2 {
		t.Fatalf("shared resolver did not coalesce concurrent DNS requests: %d", n)
	}
}

func TestRecoveryCanUseIPv6Nameserver(t *testing.T) {
	_, port := testTCPListener(t, "tcp4")
	primary := startTestDNS(t, "temporary", nil)
	fallback := startTestDNSNetwork(t, "udp6", "answer", net.IPv4(127, 0, 0, 1))
	conn, timings, err := DialWithOptions(context.Background(), &net.Dialer{Resolver: primary.resolver(), Timeout: time.Second},
		"tcp4", "ipv6-resolver.alpha.test.:"+port,
		Options{FallbackServers: []string{fallback.addr}, DNSStageTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if timings.DNSFallbacks != 1 {
		t.Fatalf("%+v", timings)
	}
}

func TestPreparedPolicyDoesNotTrustMutatedPublicOptions(t *testing.T) {
	options, err := PrepareOptions(Options{FallbackServers: []string{"192.0.2.53:53"}})
	if err != nil {
		t.Fatal(err)
	}
	options.FallbackServers[0] = "invalid-url"
	if options.compiled.matches(options) {
		t.Fatal("compiled policy shared mutable public server slice")
	}
	_, timing, err := DialWithOptions(context.Background(), &net.Dialer{}, "tcp", "127.0.0.1:1", options)
	if err == nil || timing.DNSFallbacks != 0 {
		t.Fatalf("mutated invalid policy was used: err=%v timings=%+v", err, timing)
	}
}

func TestDNSRecoveryStageTimeoutComparison(t *testing.T) {
	_, port := testTCPListener(t, "tcp4")
	for _, limit := range []time.Duration{800 * time.Millisecond, 1500 * time.Millisecond} {
		t.Run(limit.String(), func(t *testing.T) {
			primary := startTestDNS(t, "silent", nil)
			fallback := startTestDNS(t, "answer", net.IPv4(127, 0, 0, 1))
			conn, timings, err := DialWithOptions(context.Background(),
				&net.Dialer{Resolver: primary.resolver(), Timeout: 4 * time.Second},
				"tcp4", "compare.alpha.test.:"+port,
				Options{FallbackServers: []string{fallback.addr}, DNSStageTimeout: limit})
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if timings.DNSFallbacks != 1 || timings.DNS < limit-50*time.Millisecond {
				t.Fatalf("unexpected DNS timings: %+v", timings)
			}
			t.Logf("stage limit=%s DNS=%s TCP=%s", limit, timings.DNS, timings.TCP)
		})
	}
}
