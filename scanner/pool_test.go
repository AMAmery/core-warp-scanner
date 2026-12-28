package scanner

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewWorkerPool(t *testing.T) {
	validFactory := defaultMockFactory(func(ctx context.Context, target netip.AddrPort) Result {
		return Result{Target: target}
	}, nil)
	validScaler := fixedScaler(8)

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
			pool, err := newWorkerPool(tc.factory, tc.scaler)
			if tc.wantErr {
				if err == nil || pool != nil {
					t.Fatalf("newWorkerPool = (%v, %v), want (nil, error)", pool, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("newWorkerPool unexpected error: %v", err)
			}
			if pool == nil {
				t.Fatal("newWorkerPool returned nil")
			}
		})
	}
}

func TestWorkerPool_Run_ValidationAndEarlyExit(t *testing.T) {
	t.Run("nil context returns error without calling scaler or factory", func(t *testing.T) {
		var workCalls atomic.Int32
		factory := defaultMockFactory(func(ctx context.Context, target netip.AddrPort) Result {
			return Result{Target: target}
		}, &workCalls)
		scaler := fixedScaler(4)

		pool, err := newWorkerPool(factory, scaler)
		if err != nil {
			t.Fatalf("newWorkerPool failed: %v", err)
		}

		if err := pool.run(nil, makeTargets(5), nil); err == nil {
			t.Fatal("expected error for nil context")
		}
		if scaler.calls.Load() != 0 || factory.calls.Load() != 0 || workCalls.Load() != 0 {
			t.Errorf("unexpected calls: scaler=%d factory=%d work=%d", scaler.calls.Load(), factory.calls.Load(), workCalls.Load())
		}
	})

	t.Run("pre-canceled context returns ctx.Err without calling scaler or factory", func(t *testing.T) {
		var workCalls atomic.Int32
		factory := defaultMockFactory(func(ctx context.Context, target netip.AddrPort) Result {
			return Result{Target: target}
		}, &workCalls)
		scaler := fixedScaler(4)

		pool, err := newWorkerPool(factory, scaler)
		if err != nil {
			t.Fatalf("newWorkerPool failed: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		err = pool.run(ctx, makeTargets(5), func(Result) {
			t.Error("onResult should not be called on pre-canceled context")
		})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if scaler.calls.Load() != 0 || factory.calls.Load() != 0 || workCalls.Load() != 0 {
			t.Errorf("unexpected calls: scaler=%d factory=%d work=%d", scaler.calls.Load(), factory.calls.Load(), workCalls.Load())
		}
	})

	t.Run("empty targets returns nil without calling scaler or factory", func(t *testing.T) {
		for _, targets := range [][]netip.AddrPort{nil, {}} {
			var workCalls atomic.Int32
			factory := defaultMockFactory(func(ctx context.Context, target netip.AddrPort) Result {
				return Result{Target: target}
			}, &workCalls)
			scaler := fixedScaler(4)

			pool, err := newWorkerPool(factory, scaler)
			if err != nil {
				t.Fatalf("newWorkerPool failed: %v", err)
			}

			err = pool.run(context.Background(), targets, func(Result) {
				t.Error("onResult should not be called for empty targets")
			})
			if err != nil {
				t.Errorf("err = %v, want nil", err)
			}
			if scaler.calls.Load() != 0 || factory.calls.Load() != 0 || workCalls.Load() != 0 {
				t.Errorf("unexpected calls: scaler=%d factory=%d work=%d", scaler.calls.Load(), factory.calls.Load(), workCalls.Load())
			}
		}
	})

	t.Run("nil worker from factory returns error without spawning goroutines", func(t *testing.T) {
		var workCalls atomic.Int32
		factory := &mockWorkerFactory{
			newFn: func(idx int) Worker {
				if idx == 1 {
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

		pool, err := newWorkerPool(factory, fixedScaler(4))
		if err != nil {
			t.Fatalf("newWorkerPool failed: %v", err)
		}

		err = pool.run(context.Background(), makeTargets(10), func(Result) {
			t.Error("onResult should not be called when worker creation fails")
		})
		if err == nil {
			t.Fatal("expected error when factory returns nil worker")
		}
		if workCalls.Load() != 0 {
			t.Errorf("work calls = %d, want 0", workCalls.Load())
		}
	})
}

func TestWorkerPool_Run_ClampsScalerOutput(t *testing.T) {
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
			scaleReturn: -5,
			wantWorkers: 1,
		},
		{
			name:        "above target count clamps down to target count",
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
			pool, err := newWorkerPool(factory, fixedScaler(tc.scaleReturn))
			if err != nil {
				t.Fatalf("newWorkerPool failed: %v", err)
			}

			var count int
			err = pool.run(context.Background(), makeTargets(tc.targetCount), func(Result) {
				count++
			})
			if err != nil {
				t.Fatalf("run failed: %v", err)
			}
			if count != tc.targetCount {
				t.Errorf("collected count = %d, want %d", count, tc.targetCount)
			}
			if got := int(factory.calls.Load()); got != tc.wantWorkers {
				t.Errorf("factory.NewWorker calls = %d, want %d", got, tc.wantWorkers)
			}
		})
	}
}

func TestWorkerPool_Run_DistinctWorkersAndSequentialCallback(t *testing.T) {
	const desiredWorkers = 25
	const targetCount = 120
	targets := makeTargets(targetCount)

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
						if ctx.Err() != nil {
							return
						}
						results <- Result{Target: target}
					}
				},
			}
		},
	}

	pool, err := newWorkerPool(factory, fixedScaler(desiredWorkers))
	if err != nil {
		t.Fatalf("newWorkerPool failed: %v", err)
	}

	// Intentionally unsynchronized slice and flag to verify sequential invocation on calling goroutine.
	var collected []Result
	var inCallback bool
	err = pool.run(context.Background(), targets, func(res Result) {
		if inCallback {
			t.Error("onResult invoked concurrently")
		}
		inCallback = true
		collected = append(collected, res)
		inCallback = false
	})
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}

	if got := int(factory.calls.Load()); got != desiredWorkers {
		t.Errorf("factory.NewWorker calls = %d, want %d", got, desiredWorkers)
	}
	if len(seenIDs) != desiredWorkers {
		t.Errorf("distinct workers executed = %d, want %d", len(seenIDs), desiredWorkers)
	}
	if len(collected) != targetCount {
		t.Fatalf("len(collected) = %d, want %d", len(collected), targetCount)
	}
}

func TestWorkerPool_Run_NilOnResult(t *testing.T) {
	const targetCount = 60
	var workCalls atomic.Int32
	factory := defaultMockFactory(func(ctx context.Context, target netip.AddrPort) Result {
		return Result{Target: target}
	}, &workCalls)

	pool, err := newWorkerPool(factory, fixedScaler(16))
	if err != nil {
		t.Fatalf("newWorkerPool failed: %v", err)
	}

	if err := pool.run(context.Background(), makeTargets(targetCount), nil); err != nil {
		t.Fatalf("run with nil onResult failed: %v", err)
	}
	if got := int(workCalls.Load()); got != targetCount {
		t.Errorf("worker evaluations = %d, want %d", got, targetCount)
	}
}

func TestWorkerPool_Run_MidFlightCancellation(t *testing.T) {
	const targetCount = 120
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
			return Result{Target: target}
		}
	}, &workCalls)

	pool, err := newWorkerPool(factory, fixedScaler(25))
	if err != nil {
		t.Fatalf("newWorkerPool failed: %v", err)
	}

	var collected []Result
	start := time.Now()
	err = pool.run(ctx, makeTargets(targetCount), func(res Result) {
		collected = append(collected, res)
	})
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if calls := int(workCalls.Load()); calls >= targetCount {
		t.Errorf("worker evaluations = %d, want < %d", calls, targetCount)
	}
	if len(collected) >= targetCount {
		t.Errorf("len(collected) = %d, want < %d", len(collected), targetCount)
	}
	if elapsed > 500*time.Millisecond {
		t.Errorf("run cancellation took too long: %v", elapsed)
	}
}
