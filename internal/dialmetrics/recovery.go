package dialmetrics

import (
	"context"
	"errors"
	"net"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"time"
)

const DefaultDNSStageTimeout = 1500 * time.Millisecond

// Options enables bounded DNS recovery only when alternate resolvers are
// explicitly configured. It never applies a new target-TCP deadline or retries
// an established connection. The ordinary Dial path is unchanged with no options.
type Options struct {
	FallbackServers []string
	DNSStageTimeout time.Duration
	compiled        *resolverPolicy
}

type resolverPolicy struct {
	servers          []string
	requestedTimeout time.Duration
	stageTimeout     time.Duration
	resolvers        [2][]*net.Resolver
}

// PrepareOptions validates and copies policy once per run. Reusing its result
// across TCP and UDP target dials keeps each alternate net.Resolver's built-in
// concurrent lookup coalescing; it adds no positive-address or negative cache.
func PrepareOptions(options Options) (Options, error) {
	options.FallbackServers = append([]string(nil), options.FallbackServers...)
	if err := ValidateOptions(options); err != nil {
		return Options{}, err
	}
	options.compiled = nil
	if len(options.FallbackServers) == 0 {
		return options, nil
	}
	p := &resolverPolicy{
		servers:          append([]string(nil), options.FallbackServers...),
		requestedTimeout: options.DNSStageTimeout,
		stageTimeout:     options.DNSStageTimeout,
	}
	if p.stageTimeout == 0 {
		p.stageTimeout = DefaultDNSStageTimeout
	}
	for strict := 0; strict < len(p.resolvers); strict++ {
		for _, server := range p.servers {
			p.resolvers[strict] = append(p.resolvers[strict], &net.Resolver{
				PreferGo: true, StrictErrors: strict != 0,
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, server)
				},
			})
		}
	}
	options.compiled = p
	return options, nil
}

func (p *resolverPolicy) matches(options Options) bool {
	if p == nil || p.requestedTimeout != options.DNSStageTimeout || len(p.servers) != len(options.FallbackServers) {
		return false
	}
	for i, server := range p.servers {
		if server != options.FallbackServers[i] {
			return false
		}
	}
	return true
}

// ValidateOptions is offline-only and emits fixed messages without config values.
func ValidateOptions(options Options) error {
	if len(options.FallbackServers) == 0 {
		if options.DNSStageTimeout != 0 {
			return errors.New("DNS stage timeout requires fallback resolvers")
		}
		return nil
	}
	if len(options.FallbackServers) > 4 {
		return errors.New("at most four DNS fallback resolvers are supported")
	}
	if options.DNSStageTimeout != 0 && (options.DNSStageTimeout < 100*time.Millisecond || options.DNSStageTimeout > 10*time.Second) {
		return errors.New("DNS stage timeout must be between 100 and 10000 milliseconds")
	}
	seen := make(map[string]bool, len(options.FallbackServers))
	for _, server := range options.FallbackServers {
		host, port, err := net.SplitHostPort(server)
		if err != nil || strings.TrimSpace(server) != server || net.ParseIP(host) == nil || port == "" {
			return errors.New("DNS fallback resolver requires literal IP and port")
		}
		for _, r := range port {
			if r < '0' || r > '9' {
				return errors.New("DNS fallback resolver port must be numeric")
			}
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("DNS fallback resolver port is out of range")
		}
		key := net.JoinHostPort(net.ParseIP(host).String(), strconv.Itoa(n))
		if seen[key] {
			return errors.New("duplicate DNS fallback resolver")
		}
		seen[key] = true
	}
	return nil
}

// DialWithOptions retains the original earliest overall dial/context deadline.
// DNS-only timeouts/temporary failures can advance to an alternate resolver.
// Each invocation remains a normal net.Dialer.DialContext, retaining its resolver
// search/hosts behavior and parallel address connection selection.
func DialWithOptions(ctx context.Context, dialer *net.Dialer, network, address string, options Options) (net.Conn, Timings, error) {
	started := time.Now()
	if !options.compiled.matches(options) {
		var err error
		options, err = PrepareOptions(options)
		if err != nil {
			return nil, Timings{}, err
		}
	}
	if len(options.FallbackServers) == 0 {
		return Dial(ctx, dialer, network, address)
	}
	stageTimeout := options.compiled.stageTimeout
	deadline := dialer.Deadline
	if dialer.Timeout != 0 {
		t := started.Add(dialer.Timeout)
		if deadline.IsZero() || t.Before(deadline) {
			deadline = t
		}
	}
	if !deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}

	var total Timings
	for attempt := 0; ; attempt++ {
		if err := contextBudgetError(ctx); err != nil {
			return nil, total, err
		}
		if attempt > 0 {
			// Each attempt uses a different resolver. The delay used for a
			// retry against the same resolver only consumes recovery budget here.
		}
		current := *dialer
		if attempt > 0 {
			strict := 0
			if dialer.Resolver != nil && dialer.Resolver.StrictErrors {
				strict = 1
			}
			current.Resolver = options.compiled.resolvers[strict][attempt-1]
			total.DNSRetries++
			total.DNSFallbacks++
		}
		conn, timing, dialErr := dialDNSBounded(ctx, current.DialContext, network, address, stageTimeout)
		total.DNS += timing.DNS
		total.TCP += timing.TCP
		if dialErr == nil {
			return conn, total, nil
		}
		if err := contextBudgetError(ctx); err != nil {
			return nil, total, preserveDNSDeadline(err, dialErr)
		}
		if !retryableDNS(dialErr) || attempt >= len(options.FallbackServers) {
			return nil, total, dialErr
		}
	}
}

func contextBudgetError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func preserveDNSDeadline(budgetErr, dialErr error) error {
	var dns *net.DNSError
	if errors.Is(budgetErr, context.DeadlineExceeded) && errors.As(dialErr, &dns) && dns.IsTimeout {
		return errors.Join(budgetErr, dialErr)
	}
	return budgetErr
}

// dnsPhase synchronizes timer completion with DNSDone, so a late timeout
// callback cannot cancel a subsequent TCP connection or a successful handoff.
type dnsPhase struct {
	mu         sync.Mutex
	finishOnce sync.Once
	active     bool
	expired    bool
	timer      *time.Timer
	done       chan struct{}
}

func newDNSPhase(limit time.Duration, cancel context.CancelFunc) *dnsPhase {
	p := &dnsPhase{active: true, done: make(chan struct{})}
	p.timer = time.AfterFunc(limit, func() {
		p.mu.Lock()
		shouldCancel := p.active
		if shouldCancel {
			p.active = false
			p.expired = true
		}
		p.mu.Unlock()
		if shouldCancel {
			cancel()
		}
		close(p.done)
	})
	return p
}

func (p *dnsPhase) finish() bool {
	if p == nil {
		return false
	}
	p.finishOnce.Do(func() {
		p.mu.Lock()
		p.active = false
		p.mu.Unlock()
		if p.timer.Stop() {
			close(p.done)
		}
		<-p.done
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.expired
}

func dialDNSBounded(parent context.Context, dial dialFunc, network, address string, limit time.Duration) (net.Conn, Timings, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var mu sync.Mutex
	var phases []*dnsPhase
	var dnsHost string
	trace := &httptrace.ClientTrace{
		DNSStart: func(info httptrace.DNSStartInfo) {
			phase := newDNSPhase(limit, cancel)
			mu.Lock()
			phases = append(phases, phase)
			dnsHost = info.Host
			mu.Unlock()
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			mu.Lock()
			var phase *dnsPhase
			if len(phases) != 0 {
				phase = phases[len(phases)-1]
			}
			mu.Unlock()
			phase.finish()
		},
	}
	conn, timing, err := dialOnce(httptrace.WithClientTrace(ctx, trace), dial, network, address)
	mu.Lock()
	current := append([]*dnsPhase(nil), phases...)
	host := dnsHost
	mu.Unlock()
	expired := false
	for _, phase := range current {
		if phase.finish() {
			expired = true
		}
	}
	if parentErr := contextBudgetError(parent); parentErr != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, timing, preserveDNSDeadline(parentErr, err)
	}
	if expired {
		if conn != nil {
			conn.Close()
		}
		return nil, timing, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{
			Err: "DNS stage timeout", Name: host, IsTimeout: true, IsTemporary: true,
		}}
	}
	return conn, timing, err
}
