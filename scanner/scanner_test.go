package scanner

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockWorker struct {
	id      int
	workFn  func(ctx context.Context, jobs <-chan netip.AddrPort, results chan<- Result)
	onEnter func(id int)
}

func (w *mockWorker) Work(ctx context.Context, jobs <-chan netip.AddrPort, results chan<- Result) {
	if w.onEnter != nil {
		w.onEnter(w.id)
	}
	w.workFn(ctx, jobs, results)
}

type mockWorkerFactory struct {
	newFn func(callIdx int) Worker
	calls atomic.Int32
}

func (f *mockWorkerFactory) NewWorker() Worker {
	idx := int(f.calls.Add(1) - 1)
	return f.newFn(idx)
}

type mockScaler struct {
	scaleFn func(targets []netip.AddrPort) int
	calls   atomic.Int32
}

func (s *mockScaler) Scale(targets []netip.AddrPort) int {
	s.calls.Add(1)
	return s.scaleFn(targets)
}

func defaultMockFactory(measureFn func(ctx context.Context, target netip.AddrPort) Result, calls *atomic.Int32) *mockWorkerFactory {
	return &mockWorkerFactory{
		newFn: func(idx int) Worker {
			return &mockWorker{
				id: idx,
				workFn: func(ctx context.Context, jobs <-chan netip.AddrPort, results chan<- Result) {
					for target := range jobs {
						if ctx.Err() != nil {
							return
						}
						if calls != nil {
							calls.Add(1)
						}
						results <- measureFn(ctx, target)
					}
				},
			}
		},
	}
}

func fixedScaler(n int) *mockScaler {
	return &mockScaler{
		scaleFn: func([]netip.AddrPort) int {
			return n
		},
	}
}

func makeTargets(n int) []netip.AddrPort {
	targets := make([]netip.AddrPort, n)
	for i := range n {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		targets[i] = netip.AddrPortFrom(ip, 2408)
	}
	return targets
}

func TestNew(t *testing.T) {
	validFactory := defaultMockFactory(func(ctx context.Context, target netip.AddrPort) Result {
		return Result{Target: target}
	}, nil)
	validScaler := fixedScaler(10)

	tests := []struct {
		name    string
		factory WorkerFactory
		scaler  WorkerScaler
		wantErr bool
	}{
		{
			name:    "nil factory",
			factory: nil,
			scaler:  validScaler,
			wantErr: true,
		},
		{
			name:    "nil scaler",
			factory: validFactory,
			scaler:  nil,
			wantErr: true,
		},
		{
			name:    "both nil",
			factory: nil,
			scaler:  nil,
			wantErr: true,
		},
		{
			name:    "valid factory and scaler",
			factory: validFactory,
			scaler:  validScaler,
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(tc.factory, tc.scaler)
			if tc.wantErr {
				if err == nil || s != nil {
					t.Fatalf("New = (%v, %v), want (nil, error)", s, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("New unexpected error: %v", err)
			}
			if s == nil {
				t.Fatal("New returned nil Scanner")
			}
		})
	}
}

func TestScanner_Scan_EmptyTargets(t *testing.T) {
	for _, targets := range [][]netip.AddrPort{nil, {}} {
		var workCalls atomic.Int32
		factory := defaultMockFactory(func(ctx context.Context, target netip.AddrPort) Result {
			t.Error("worker should not execute for empty targets")
			return Result{Target: target}
		}, &workCalls)
		scaler := fixedScaler(5)

		s, err := New(factory, scaler)
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}

		res, err := s.Scan(context.Background(), targets)
		if err != nil {
			t.Errorf("Scan(empty) error = %v, want nil", err)
		}
		if res != nil {
			t.Errorf("Scan(empty) = %v, want nil", res)
		}
		if scaler.calls.Load() != 0 {
			t.Errorf("scaler calls = %d, want 0", scaler.calls.Load())
		}
		if factory.calls.Load() != 0 {
			t.Errorf("factory calls = %d, want 0", factory.calls.Load())
		}
		if workCalls.Load() != 0 {
			t.Errorf("work calls = %d, want 0", workCalls.Load())
		}
	}
}

func TestScanner_Scan_DistinctWorkersCreated(t *testing.T) {
	const desiredWorkers = 4
	targets := makeTargets(12)

	var mu sync.Mutex
	seenIDs := make(map[int]struct{}, desiredWorkers)

	factory := &mockWorkerFactory{
		newFn: func(idx int) Worker {
			return &mockWorker{
				id: idx,
				onEnter: func(id int) {
					mu.Lock()
					seenIDs[id] = struct{}{}
					mu.Unlock()
				},
				workFn: func(ctx context.Context, jobs <-chan netip.AddrPort, results chan<- Result) {
					for target := range jobs {
						results <- Result{Target: target}
					}
				},
			}
		},
	}

	s, err := New(factory, fixedScaler(desiredWorkers))
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	results, err := s.Scan(context.Background(), targets)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if len(results) != len(targets) {
		t.Fatalf("len(results) = %d, want %d", len(results), len(targets))
	}
	if got := int(factory.calls.Load()); got != desiredWorkers {
		t.Errorf("factory.NewWorker calls = %d, want %d", got, desiredWorkers)
	}
	if len(seenIDs) != desiredWorkers {
		t.Errorf("distinct worker instances executed = %d, want %d", len(seenIDs), desiredWorkers)
	}
	for id := range desiredWorkers {
		if _, ok := seenIDs[id]; !ok {
			t.Errorf("worker instance %d did not execute", id)
		}
	}
}

func TestScanner_Scan_ClampsScalerOutput(t *testing.T) {
	tests := []struct {
		name        string
		targetCount int
		scaleReturn int
		wantWorkers int
	}{
		{
			name:        "zero clamps up to 1",
			targetCount: 5,
			scaleReturn: 0,
			wantWorkers: 1,
		},
		{
			name:        "negative clamps up to 1",
			targetCount: 5,
			scaleReturn: -10,
			wantWorkers: 1,
		},
		{
			name:        "exceeding target count clamps down to target count",
			targetCount: 5,
			scaleReturn: 100,
			wantWorkers: 5,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			factory := defaultMockFactory(func(ctx context.Context, target netip.AddrPort) Result {
				return Result{Target: target}
			}, nil)
			s, err := New(factory, fixedScaler(tc.scaleReturn))
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}

			results, err := s.Scan(context.Background(), makeTargets(tc.targetCount))
			if err != nil {
				t.Fatalf("Scan failed: %v", err)
			}
			if len(results) != tc.targetCount {
				t.Fatalf("len(results) = %d, want %d", len(results), tc.targetCount)
			}
			if got := int(factory.calls.Load()); got != tc.wantWorkers {
				t.Errorf("factory.NewWorker calls = %d, want %d", got, tc.wantWorkers)
			}
		})
	}
}

func TestScanner_Scan_NilWorkerFromFactory(t *testing.T) {
	var workCalls atomic.Int32
	factory := &mockWorkerFactory{
		newFn: func(idx int) Worker {
			if idx == 2 {
				return nil
			}
			return &mockWorker{
				id: idx,
				workFn: func(ctx context.Context, jobs <-chan netip.AddrPort, results chan<- Result) {
					workCalls.Add(1)
					for target := range jobs {
						results <- Result{Target: target}
					}
				},
			}
		},
	}

	s, err := New(factory, fixedScaler(4))
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	results, err := s.Scan(context.Background(), makeTargets(10))
	if err == nil {
		t.Fatal("expected error when factory returns nil worker")
	}
	if results != nil {
		t.Errorf("expected nil results, got %v", results)
	}
	if workCalls.Load() != 0 {
		t.Errorf("expected 0 worker goroutines started, got %d calls", workCalls.Load())
	}
}

func TestScanner_Scan_AllTargetsProcessed(t *testing.T) {
	const count = 120
	targets := makeTargets(count)
	origTargets := slices.Clone(targets)

	var workCalls atomic.Int32
	factory := defaultMockFactory(func(ctx context.Context, target netip.AddrPort) Result {
		return Result{
			Target:     target,
			AvgLatency: 15 * time.Millisecond,
			MinLatency: 10 * time.Millisecond,
			Jitter:     2 * time.Millisecond,
		}
	}, &workCalls)

	s, err := New(factory, fixedScaler(50))
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	results, err := s.Scan(context.Background(), targets)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if !slices.Equal(targets, origTargets) {
		t.Error("Scan mutated input targets slice")
	}
	if int(workCalls.Load()) != count {
		t.Errorf("worker evaluations = %d, want %d", workCalls.Load(), count)
	}
	if len(results) != count {
		t.Fatalf("len(results) = %d, want %d", len(results), count)
	}

	seen := make(map[netip.AddrPort]int, count)
	for _, r := range results {
		seen[r.Target]++
		if !r.Reachable() || r.AvgLatency != 15*time.Millisecond {
			t.Errorf("unexpected result for %v: %+v", r.Target, r)
		}
	}
	for _, target := range origTargets {
		if seen[target] != 1 {
			t.Errorf("target %v seen %d times, want 1", target, seen[target])
		}
	}
}

func TestScanner_Scan_ConcurrencyBounded(t *testing.T) {
	runBoundedCheck := func(t *testing.T, count int, scaled int, maxAllowed int32) {
		t.Helper()
		var current atomic.Int32
		var maxObserved atomic.Int32

		factory := defaultMockFactory(func(ctx context.Context, target netip.AddrPort) Result {
			cur := current.Add(1)
			for {
				prev := maxObserved.Load()
				if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			current.Add(-1)
			return Result{Target: target}
		}, nil)

		s, err := New(factory, fixedScaler(scaled))
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}

		results, err := s.Scan(context.Background(), makeTargets(count))
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if len(results) != count {
			t.Fatalf("len(results) = %d, want %d", len(results), count)
		}

		peak := maxObserved.Load()
		if peak <= 1 {
			t.Errorf("expected concurrent execution (maxObserved > 1), got %d", peak)
		}
		if peak > maxAllowed {
			t.Errorf("maxObserved = %d exceeded limit %d", peak, maxAllowed)
		}
	}

	t.Run("large batch capped at scaler limit", func(t *testing.T) {
		runBoundedCheck(t, 120, 25, 25)
	})

	t.Run("small batch capped at target count", func(t *testing.T) {
		runBoundedCheck(t, 5, 50, 5)
	})
}

func TestScanner_Scan_PreCanceledContext(t *testing.T) {
	var workCalls atomic.Int32
	factory := defaultMockFactory(func(ctx context.Context, target netip.AddrPort) Result {
		t.Error("worker should not run on pre-canceled context")
		return Result{Target: target}
	}, &workCalls)
	scaler := fixedScaler(10)

	s, err := New(factory, scaler)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	results, err := s.Scan(ctx, makeTargets(20))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if results != nil {
		t.Errorf("results = %v, want nil", results)
	}
	if scaler.calls.Load() != 0 || factory.calls.Load() != 0 || workCalls.Load() != 0 {
		t.Errorf("expected 0 calls (scaler=%d, factory=%d, work=%d)", scaler.calls.Load(), factory.calls.Load(), workCalls.Load())
	}
}

func TestScanner_Scan_MidFlightCancellation(t *testing.T) {
	const count = 120
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var started atomic.Int32
	var workCalls atomic.Int32
	factory := defaultMockFactory(func(ctx context.Context, target netip.AddrPort) Result {
		if started.Add(1) == 5 {
			cancel()
		}
		select {
		case <-ctx.Done():
			return Result{Target: target, PacketLoss: 100.0, Err: ctx.Err()}
		case <-time.After(25 * time.Millisecond):
			return Result{Target: target, AvgLatency: time.Millisecond}
		}
	}, &workCalls)

	s, err := New(factory, fixedScaler(25))
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	start := time.Now()
	results, err := s.Scan(ctx, makeTargets(count))
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if calls := int(workCalls.Load()); calls >= count {
		t.Errorf("worker evaluations = %d, expected < %d due to early cancellation", calls, count)
	}
	if len(results) >= count {
		t.Errorf("len(results) = %d, expected < %d", len(results), count)
	}
	if elapsed > 500*time.Millisecond {
		t.Errorf("Scan cancellation took too long: %v", elapsed)
	}
}
