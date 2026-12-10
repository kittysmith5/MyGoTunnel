package preconnect

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func timerEntry(now time.Time, refresh time.Duration) *Entry {
	return &Entry{refreshAt: now.Add(refresh), expires: now.Add(refresh + time.Minute)}
}

func TestNextManageWakeUsesOnlyActionableFutureDeadlines(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name string
		want time.Duration
		set  func(*Pool)
	}{
		{"renew-first-entry", 7 * time.Second, func(p *Pool) {
			p.idle = []*Entry{timerEntry(now, 7*time.Second), timerEntry(now, 12*time.Second)}
		}},
		{"surplus-waits-for-last-fresh-keeper", 12 * time.Second, func(p *Pool) {
			p.target = 1
			p.idle = []*Entry{timerEntry(now, -time.Second), timerEntry(now, 12*time.Second)}
		}},
		{"fill-signals-completion-instead-of-stale-refresh-spin", 30 * time.Second, func(p *Pool) {
			p.filling = 1
			p.idle = []*Entry{timerEntry(now, -time.Second)}
		}},
		{"cooldown-before-refresh", 3 * time.Second, func(p *Pool) {
			p.nextRetry = now.Add(3 * time.Second)
			p.idle = []*Entry{timerEntry(now, time.Second)}
		}},
		{"expired-cooldown-with-fill-is-not-a-zero-delay-loop", 30 * time.Second, func(p *Pool) {
			p.nextRetry = now.Add(-time.Second)
			p.filling = 1
			p.idle = []*Entry{timerEntry(now, -time.Second)}
		}},
		{"single-keeper-at-hard-cap-waits-for-guard", 30 * time.Second, func(p *Pool) {
			p.target, p.opts.Size, p.opts.MaxSize = 1, 1, 1
			p.idle = []*Entry{timerEntry(now, time.Second)}
		}},
		{"adaptive-demand-window", 5 * time.Second, func(p *Pool) {
			p.opts.AdaptiveIdle = true
			p.demandStart = now.Add(-25 * time.Second)
		}},
		{"adaptive-low-demand-shrink", 3 * time.Second, func(p *Pool) {
			p.opts.AdaptiveIdle, p.lowDemand = true, true
			p.lastShrink = now.Add(-27 * time.Second)
		}},
		{"ordinary-grown-pool-quiet-boundary", 3 * time.Second, func(p *Pool) {
			p.target = 3
			p.lastDemand = now.Add(-27 * time.Second)
			p.lastShrink = now.Add(-29 * time.Second)
		}},
		{"explicit-idle-boundary", 5 * time.Second, func(p *Pool) {
			p.opts.IdleSize, p.opts.IdleAfter = 1, 40*time.Second
			p.lastDemand = now.Add(-35 * time.Second)
			p.lastShrink = now.Add(-25 * time.Second)
		}},
		{"explicit-idle-still-needs-thirty-quiet-seconds", 5 * time.Second, func(p *Pool) {
			p.opts.IdleSize, p.opts.IdleAfter = 1, 20*time.Second
			p.lastDemand = now.Add(-25 * time.Second)
			p.lastShrink = now.Add(-29 * time.Second)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Pool{opts: Options{Size: 2, MaxSize: 4}, target: 2,
				lastDemand: now, lastShrink: now, demandStart: now}
			tc.set(p)
			if got := p.nextManageWakeLocked(now).Sub(now); got != tc.want {
				t.Fatalf("next wake %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIdleManagerTimerDoesNotPollEveryHundredMilliseconds(t *testing.T) {
	start := time.Now()
	p := &Pool{opts: Options{Size: 1, MaxSize: 1, IdleTTL: 2 * time.Minute}, target: 1,
		lastDemand: start, lastShrink: start, demandStart: start,
		idle: []*Entry{{refreshAt: start.Add(81 * time.Second), expires: start.Add(105 * time.Second)}}}
	// Advance the controller clock rather than waiting 70 wall-clock seconds.
	// Guard expiry and fill completion have their own signals, covered below;
	// a valid long-lived keeper does not justify 700 periodic management polls.
	wakes := 0
	for now := start; ; {
		next := p.nextManageWakeLocked(now)
		if !next.After(now) {
			t.Fatal("controller would busy-loop")
		}
		if next.After(start.Add(70 * time.Second)) {
			break
		}
		wakes++
		now = next
	}
	if wakes != 2 {
		t.Fatalf("quiet controller woke %d times in 70 simulated seconds, want 2", wakes)
	}
}

func waitManageAttempt(t *testing.T, attempts <-chan int, want int) {
	t.Helper()
	select {
	case got := <-attempts:
		if got != want {
			t.Fatalf("factory call %d, want %d", got, want)
		}
	case <-time.After(750 * time.Millisecond):
		t.Fatal("manager did not wake for a changed pool")
	}
}

func waitManageAttemptTime(t *testing.T, attempts <-chan time.Time) time.Time {
	t.Helper()
	select {
	case at := <-attempts:
		return at
	case <-time.After(750 * time.Millisecond):
		t.Fatal("manager factory did not start")
		return time.Time{}
	}
}

func TestManagerTimerIsInterruptedByTakeAndFillCompletion(t *testing.T) {
	f := &pipeFactory{}
	defer f.close()
	var calls atomic.Int32
	attempts := make(chan int, 4)
	release := make(chan struct{})
	p, err := New(Options{Size: 1, MaxSize: 1, IdleTTL: time.Hour}, func(ctx context.Context) (*Entry, error) {
		n := int(calls.Add(1))
		select {
		case attempts <- n:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if n == 2 {
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return f.create(ctx)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	waitManageAttempt(t, attempts, 1)
	idle(t, p, 1)
	taken := p.Take(context.Background())
	if taken == nil {
		t.Fatal("prepared entry unavailable")
	}
	defer taken.Conn.Close()
	waitManageAttempt(t, attempts, 2)
	close(release)
	idle(t, p, 1)
	takenAgain := p.Take(context.Background())
	if takenAgain == nil {
		t.Fatal("completed fill not published")
	}
	defer takenAgain.Conn.Close()
	waitManageAttempt(t, attempts, 3)
}

func TestManagerTimerHonorsRetryDeadline(t *testing.T) {
	f := &pipeFactory{}
	defer f.close()
	const retry = 40 * time.Millisecond
	var calls atomic.Int32
	attempts := make(chan time.Time, 2)
	p, err := New(Options{Size: 1, RetryMin: retry, RetryMax: retry}, func(ctx context.Context) (*Entry, error) {
		select {
		case attempts <- time.Now():
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if calls.Add(1) == 1 {
			return nil, errors.New("temporary test failure")
		}
		return f.create(ctx)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	first := waitManageAttemptTime(t, attempts)
	select {
	case second := <-attempts:
		if second.Sub(first) < retry {
			t.Fatal("retry escaped shared cooldown")
		}
	case <-time.After(750 * time.Millisecond):
		t.Fatal("retry deadline was hidden by idle timer")
	}
	idle(t, p, 1)
}

func TestManagerTimerKeepsGuardExpiryRefillAtSingleEntryCap(t *testing.T) {
	f := &pipeFactory{}
	defer f.close()
	attempts := make(chan time.Time, 4)
	p, err := New(Options{Size: 1, MaxSize: 1, IdleTTL: 80 * time.Millisecond}, func(ctx context.Context) (*Entry, error) {
		select {
		case attempts <- time.Now():
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return f.create(ctx)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	waitManageAttemptTime(t, attempts)
	old := idle(t, p, 1)
	select {
	case at := <-attempts:
		if at.Before(old.expires) {
			t.Fatal("proactively retired the final hard-cap keeper")
		}
	case <-time.After(750 * time.Millisecond):
		t.Fatal("guard expiry did not interrupt the idle timer")
	}
	idle(t, p, 1)
}
