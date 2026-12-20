package intel

import (
	"context"
	"sync"
	"time"
)

// Gate serializes calls with a minimum interval between them. Tests replace
// Sleep (and Now) to make retries and throttling instant.
type Gate struct {
	Interval time.Duration
	Sleep    func(ctx context.Context, d time.Duration) error
	Now      func() time.Time

	mu   sync.Mutex
	last time.Time
}

func NewGate(interval time.Duration) *Gate {
	return &Gate{Interval: interval}
}

func (g *Gate) sleepFn() func(context.Context, time.Duration) error {
	if g.Sleep != nil {
		return g.Sleep
	}
	return func(ctx context.Context, d time.Duration) error {
		if d <= 0 {
			return nil
		}
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-timer.C:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (g *Gate) nowFn() func() time.Time {
	if g.Now != nil {
		return g.Now
	}
	return time.Now
}

// Wait sleeps out the shared interval since the last call, then stamps this
// one. The lock stays held during the sleep so callers cannot bunch up.
func (g *Gate) Wait(ctx context.Context) error {
	if g == nil || g.Interval <= 0 {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFn()()
	if wait := g.Interval - now.Sub(g.last); wait > 0 && !g.last.IsZero() {
		if err := g.sleepFn()(ctx, wait); err != nil {
			return err
		}
		now = g.nowFn()()
	}
	g.last = now
	return nil
}
