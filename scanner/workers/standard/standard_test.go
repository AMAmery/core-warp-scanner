package standard

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"core-warp-scanner/scanner"
)

type mockMeasurer struct {
	fn    func(ctx context.Context, target netip.AddrPort) scanner.Result
	calls atomic.Int32
}

func (m *mockMeasurer) Measure(ctx context.Context, target netip.AddrPort) scanner.Result {
	m.calls.Add(1)
	return m.fn(ctx, target)
}

func TestNewFactory(t *testing.T) {
	if f, err := NewFactory(nil); err == nil || f != nil {
		t.Fatalf("NewFactory(nil) = (%v, %v), want (nil, error)", f, err)
	}

	m := &mockMeasurer{
		fn: func(ctx context.Context, target netip.AddrPort) scanner.Result {
			return scanner.Result{Target: target}
		},
	}
	f, err := NewFactory(m)
	if err != nil {
		t.Fatalf("NewFactory(valid) unexpected error: %v", err)
	}
	if f == nil {
		t.Fatal("NewFactory(valid) returned nil")
	}
}

func TestFactory_NewWorker(t *testing.T) {
	m := &mockMeasurer{
		fn: func(ctx context.Context, target netip.AddrPort) scanner.Result {
			return scanner.Result{Target: target}
		},
	}
	f, err := NewFactory(m)
	if err != nil {
		t.Fatalf("NewFactory failed: %v", err)
	}

	w1 := f.NewWorker()
	w2 := f.NewWorker()
	if w1 == nil || w2 == nil {
		t.Fatalf("NewWorker returned nil: w1=%v, w2=%v", w1, w2)
	}
	ptr1, ok1 := w1.(*Worker)
	ptr2, ok2 := w2.(*Worker)
	if !ok1 || !ok2 {
		t.Fatalf("expected *Worker concrete types, got %T and %T", w1, w2)
	}
	if ptr1 == ptr2 {
		t.Errorf("NewWorker returned identical *Worker pointer %p on consecutive calls", ptr1)
	}
}

func TestWorker_Work(t *testing.T) {
	t.Run("processes all queued targets until jobs closes", func(t *testing.T) {
		m := &mockMeasurer{
			fn: func(ctx context.Context, target netip.AddrPort) scanner.Result {
				return scanner.Result{
					Target:     target,
					AvgLatency: 12 * time.Millisecond,
				}
			},
		}
		f, err := NewFactory(m)
		if err != nil {
			t.Fatalf("NewFactory failed: %v", err)
		}
		w := f.NewWorker()

		targets := []netip.AddrPort{
			netip.MustParseAddrPort("162.159.192.1:2408"),
			netip.MustParseAddrPort("162.159.192.2:2408"),
			netip.MustParseAddrPort("162.159.192.3:2408"),
		}
		jobs := make(chan netip.AddrPort, len(targets))
		results := make(chan scanner.Result, len(targets))
		for _, target := range targets {
			jobs <- target
		}
		close(jobs)

		w.Work(context.Background(), jobs, results)
		close(results)

		var got []scanner.Result
		for res := range results {
			got = append(got, res)
		}
		if len(got) != len(targets) {
			t.Fatalf("len(results) = %d, want %d", len(got), len(targets))
		}
		for i, target := range targets {
			if got[i].Target != target || got[i].AvgLatency != 12*time.Millisecond {
				t.Errorf("result[%d] = %+v, want target %v", i, got[i], target)
			}
		}
	})

	t.Run("exits early on pre-canceled context", func(t *testing.T) {
		m := &mockMeasurer{
			fn: func(ctx context.Context, target netip.AddrPort) scanner.Result {
				t.Error("measurer should not be called when context is already canceled")
				return scanner.Result{Target: target}
			},
		}
		f, err := NewFactory(m)
		if err != nil {
			t.Fatalf("NewFactory failed: %v", err)
		}
		w := f.NewWorker()

		jobs := make(chan netip.AddrPort, 3)
		results := make(chan scanner.Result, 3)
		jobs <- netip.MustParseAddrPort("162.159.192.1:2408")
		jobs <- netip.MustParseAddrPort("162.159.192.2:2408")
		close(jobs)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		w.Work(ctx, jobs, results)
		close(results)

		if len(results) != 0 {
			t.Errorf("expected 0 results on pre-canceled context, got %d", len(results))
		}
		if m.calls.Load() != 0 {
			t.Errorf("measurer calls = %d, want 0", m.calls.Load())
		}
	})

	t.Run("exits early on mid-flight canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &mockMeasurer{
			fn: func(ctx context.Context, target netip.AddrPort) scanner.Result {
				cancel()
				return scanner.Result{Target: target}
			},
		}
		f, err := NewFactory(m)
		if err != nil {
			t.Fatalf("NewFactory failed: %v", err)
		}
		w := f.NewWorker()

		jobs := make(chan netip.AddrPort, 4)
		results := make(chan scanner.Result, 4)
		for i := range 4 {
			jobs <- netip.AddrPortFrom(netip.AddrFrom4([4]byte{162, 159, 192, byte(i + 1)}), 2408)
		}
		close(jobs)

		w.Work(ctx, jobs, results)
		close(results)

		if calls := m.calls.Load(); calls != 1 {
			t.Errorf("measurer calls = %d, want 1", calls)
		}
		if len(results) != 1 {
			t.Errorf("len(results) = %d, want 1", len(results))
		}
	})
}
