package fixed

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"core-warp-scanner/scanner"
)

type mockProber struct {
	fn    func(ctx context.Context, target netip.AddrPort) (time.Duration, error)
	calls atomic.Int32
}

func (m *mockProber) Probe(ctx context.Context, target netip.AddrPort) (time.Duration, error) {
	m.calls.Add(1)
	return m.fn(ctx, target)
}

func scriptedProber(outcomes []probeOutcome) *mockProber {
	var idx atomic.Int32
	return &mockProber{
		fn: func(ctx context.Context, target netip.AddrPort) (time.Duration, error) {
			i := int(idx.Add(1) - 1)
			if i >= len(outcomes) {
				return 0, errors.New("unexpected extra probe call")
			}
			return outcomes[i].rtt, outcomes[i].err
		},
	}
}

type probeOutcome struct {
	rtt time.Duration
	err error
}

func TestNew(t *testing.T) {
	validProber := &mockProber{
		fn: func(context.Context, netip.AddrPort) (time.Duration, error) {
			return time.Millisecond, nil
		},
	}

	tests := []struct {
		name     string
		prober   scanner.Prober
		attempts int
		interval time.Duration
		wantErr  bool
	}{
		{
			name:     "nil prober",
			prober:   nil,
			attempts: 3,
			interval: 0,
			wantErr:  true,
		},
		{
			name:     "zero attempts",
			prober:   validProber,
			attempts: 0,
			interval: 0,
			wantErr:  true,
		},
		{
			name:     "negative attempts",
			prober:   validProber,
			attempts: -2,
			interval: 10 * time.Millisecond,
			wantErr:  true,
		},
		{
			name:     "negative interval",
			prober:   validProber,
			attempts: 3,
			interval: -time.Millisecond,
			wantErr:  true,
		},
		{
			name:     "valid config with zero interval",
			prober:   validProber,
			attempts: 1,
			interval: 0,
			wantErr:  false,
		},
		{
			name:     "valid config with positive interval",
			prober:   validProber,
			attempts: 4,
			interval: 25 * time.Millisecond,
			wantErr:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := New(tc.prober, tc.attempts, tc.interval)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if m != nil {
					t.Fatalf("expected nil Measurer on error, got %v", m)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if m == nil {
				t.Fatal("expected non-nil Measurer")
			}
		})
	}
}

func TestMeasurer_Measure(t *testing.T) {
	validTarget := netip.MustParseAddrPort("162.159.192.1:2408")

	t.Run("invalid target returns error without probing", func(t *testing.T) {
		p := &mockProber{
			fn: func(context.Context, netip.AddrPort) (time.Duration, error) {
				return 0, errors.New("should not be called")
			},
		}
		m, err := New(p, 3, 0)
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}

		res := m.Measure(context.Background(), netip.AddrPort{})
		if p.calls.Load() != 0 {
			t.Errorf("prober calls = %d, want 0", p.calls.Load())
		}
		if res.Err == nil {
			t.Fatal("expected non-nil error")
		}
		if res.PacketLoss != 100.0 {
			t.Errorf("PacketLoss = %v, want 100.0", res.PacketLoss)
		}
		if res.Reachable() {
			t.Error("expected Reachable() == false")
		}
	})

	t.Run("table-driven outcome aggregation", func(t *testing.T) {
		errProbe1 := errors.New("timeout 1")
		errProbe2 := errors.New("timeout 2")
		errLast := errors.New("final probe error")

		tests := []struct {
			name          string
			attempts      int
			outcomes      []probeOutcome
			wantMin       time.Duration
			wantAvg       time.Duration
			wantJitter    time.Duration
			wantLoss      float64
			wantErr       error
			wantReachable bool
		}{
			{
				name:          "single attempt success",
				attempts:      1,
				outcomes:      []probeOutcome{{rtt: 25 * time.Millisecond}},
				wantMin:       25 * time.Millisecond,
				wantAvg:       25 * time.Millisecond,
				wantJitter:    0,
				wantLoss:      0.0,
				wantErr:       nil,
				wantReachable: true,
			},
			{
				name:     "multiple attempts 100 percent success",
				attempts: 4,
				outcomes: []probeOutcome{
					{rtt: 10 * time.Millisecond},
					{rtt: 30 * time.Millisecond},
					{rtt: 20 * time.Millisecond},
					{rtt: 40 * time.Millisecond},
				},
				wantMin:       10 * time.Millisecond,
				wantAvg:       25 * time.Millisecond,
				wantJitter:    50 * time.Millisecond / 3,
				wantLoss:      0.0,
				wantErr:       nil,
				wantReachable: true,
			},
			{
				name:     "partial packet loss 2 of 4 succeed",
				attempts: 4,
				outcomes: []probeOutcome{
					{err: errProbe1},
					{rtt: 15 * time.Millisecond},
					{err: errProbe2},
					{rtt: 35 * time.Millisecond},
				},
				wantMin:       15 * time.Millisecond,
				wantAvg:       25 * time.Millisecond,
				wantJitter:    20 * time.Millisecond,
				wantLoss:      50.0,
				wantErr:       nil,
				wantReachable: true,
			},
			{
				name:     "partial packet loss 1 of 3 succeeds has zero jitter",
				attempts: 3,
				outcomes: []probeOutcome{
					{err: errProbe1},
					{rtt: 42 * time.Millisecond},
					{err: errProbe2},
				},
				wantMin:       42 * time.Millisecond,
				wantAvg:       42 * time.Millisecond,
				wantJitter:    0,
				wantLoss:      float64(2) / float64(3) * 100.0,
				wantErr:       nil,
				wantReachable: true,
			},
			{
				name:     "100 percent failure captures last error",
				attempts: 3,
				outcomes: []probeOutcome{
					{err: errProbe1},
					{err: errProbe2},
					{err: errLast},
				},
				wantMin:       0,
				wantAvg:       0,
				wantJitter:    0,
				wantLoss:      100.0,
				wantErr:       errLast,
				wantReachable: false,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				p := scriptedProber(tc.outcomes)
				m, err := New(p, tc.attempts, 0)
				if err != nil {
					t.Fatalf("New failed: %v", err)
				}

				res := m.Measure(context.Background(), validTarget)
				if res.Target != validTarget {
					t.Errorf("Target = %v, want %v", res.Target, validTarget)
				}
				if int(p.calls.Load()) != tc.attempts {
					t.Errorf("prober calls = %d, want %d", p.calls.Load(), tc.attempts)
				}
				if res.MinLatency != tc.wantMin {
					t.Errorf("MinLatency = %v, want %v", res.MinLatency, tc.wantMin)
				}
				if res.AvgLatency != tc.wantAvg {
					t.Errorf("AvgLatency = %v, want %v", res.AvgLatency, tc.wantAvg)
				}
				if res.Jitter != tc.wantJitter {
					t.Errorf("Jitter = %v, want %v", res.Jitter, tc.wantJitter)
				}
				if res.PacketLoss != tc.wantLoss {
					t.Errorf("PacketLoss = %v, want %v", res.PacketLoss, tc.wantLoss)
				}
				if !errors.Is(res.Err, tc.wantErr) {
					t.Errorf("Err = %v, want %v", res.Err, tc.wantErr)
				}
				if res.Reachable() != tc.wantReachable {
					t.Errorf("Reachable() = %v, want %v", res.Reachable(), tc.wantReachable)
				}
			})
		}
	})

	t.Run("pre-canceled context makes zero prober calls", func(t *testing.T) {
		p := &mockProber{
			fn: func(context.Context, netip.AddrPort) (time.Duration, error) {
				return 0, errors.New("should not be called")
			},
		}
		m, err := New(p, 3, 50*time.Millisecond)
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		res := m.Measure(ctx, validTarget)
		if p.calls.Load() != 0 {
			t.Errorf("prober calls = %d, want 0", p.calls.Load())
		}
		if !errors.Is(res.Err, context.Canceled) {
			t.Errorf("Err = %v, want context.Canceled", res.Err)
		}
		if res.PacketLoss != 100.0 {
			t.Errorf("PacketLoss = %v, want 100.0", res.PacketLoss)
		}
		if res.Reachable() {
			t.Error("expected Reachable() == false")
		}
	})

	t.Run("mid-flight context cancellation after attempt stops early", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		p := &mockProber{
			fn: func(ctx context.Context, target netip.AddrPort) (time.Duration, error) {
				cancel()
				return 0, errors.New("probe interrupted")
			},
		}
		m, err := New(p, 5, 0)
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}

		res := m.Measure(ctx, validTarget)
		if p.calls.Load() != 1 {
			t.Errorf("prober calls = %d, want 1", p.calls.Load())
		}
		if !errors.Is(res.Err, context.Canceled) {
			t.Errorf("Err = %v, want context.Canceled", res.Err)
		}
		if res.PacketLoss != 100.0 {
			t.Errorf("PacketLoss = %v, want 100.0", res.PacketLoss)
		}
		if res.Reachable() {
			t.Error("expected Reachable() == false")
		}
	})

	t.Run("positive interval runs all attempts when uncanceled", func(t *testing.T) {
		p := scriptedProber([]probeOutcome{
			{rtt: 10 * time.Millisecond},
			{rtt: 20 * time.Millisecond},
		})
		m, err := New(p, 2, 10*time.Millisecond)
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}

		res := m.Measure(context.Background(), validTarget)
		if p.calls.Load() != 2 {
			t.Errorf("prober calls = %d, want 2", p.calls.Load())
		}
		if res.Err != nil || !res.Reachable() || res.AvgLatency != 15*time.Millisecond || res.MinLatency != 10*time.Millisecond || res.Jitter != 10*time.Millisecond {
			t.Errorf("unexpected result: %+v", res)
		}
	})

	t.Run("mid-flight context cancellation during interval sleep aborts promptly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var once sync.Once
		firstStarted := make(chan struct{})
		p := &mockProber{
			fn: func(ctx context.Context, target netip.AddrPort) (time.Duration, error) {
				once.Do(func() { close(firstStarted) })
				return 10 * time.Millisecond, nil
			},
		}
		m, err := New(p, 4, 2*time.Second)
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}

		go func() {
			<-firstStarted
			time.Sleep(20 * time.Millisecond)
			cancel()
		}()

		start := time.Now()
		res := m.Measure(ctx, validTarget)
		elapsed := time.Since(start)

		if p.calls.Load() != 1 {
			t.Errorf("prober calls = %d, want 1", p.calls.Load())
		}
		if !errors.Is(res.Err, context.Canceled) {
			t.Errorf("Err = %v, want context.Canceled", res.Err)
		}
		if res.PacketLoss != 100.0 {
			t.Errorf("PacketLoss = %v, want 100.0", res.PacketLoss)
		}
		if res.Reachable() {
			t.Error("expected Reachable() == false")
		}
		if elapsed > 500*time.Millisecond {
			t.Errorf("interval cancellation took too long: %v", elapsed)
		}
	})
}

func TestMeasurer_ConcurrentSafety(t *testing.T) {
	p := &mockProber{
		fn: func(ctx context.Context, target netip.AddrPort) (time.Duration, error) {
			base := time.Duration(target.Port()) * time.Microsecond
			return base, nil
		},
	}
	m, err := New(p, 3, time.Millisecond)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	wg.Add(workers)

	for i := range workers {
		go func(id int) {
			defer wg.Done()
			port := uint16(2400 + id)
			target := netip.AddrPortFrom(netip.AddrFrom4([4]byte{162, 159, 192, byte(id + 1)}), port)
			res := m.Measure(context.Background(), target)
			wantRTT := time.Duration(port) * time.Microsecond
			if res.Err != nil || !res.Reachable() || res.AvgLatency != wantRTT || res.MinLatency != wantRTT || res.Jitter != 0 || res.PacketLoss != 0 {
				errs <- errors.New("unexpected concurrent measurement result")
			}
		}(i)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got := p.calls.Load(); got != workers*3 {
		t.Errorf("total prober calls = %d, want %d", got, workers*3)
	}
}
