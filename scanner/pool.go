package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

// workerPool manages bounded worker instantiation, channel lifecycles, and
// goroutine coordination for concurrent target evaluation.
type workerPool struct {
	factory WorkerFactory
	scaler  WorkerScaler
}

func newWorkerPool(factory WorkerFactory, scaler WorkerScaler) (*workerPool, error) {
	if factory == nil {
		return nil, errors.New("scanner: worker factory must not be nil")
	}
	if scaler == nil {
		return nil, errors.New("scanner: worker scaler must not be nil")
	}
	return &workerPool{
		factory: factory,
		scaler:  scaler,
	}, nil
}

// run executes all targets concurrently using a scaled pool of dedicated Workers
// and drains results sequentially on the calling goroutine.
//
// When non-nil, onResult is always invoked sequentially on the calling goroutine,
// so callers do not need synchronization inside onResult.
func (p *workerPool) run(ctx context.Context, targets []netip.AddrPort, onResult func(Result)) error {
	if ctx == nil {
		return errors.New("scanner: nil context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(targets) == 0 {
		return nil
	}

	workerCount := max(1, min(p.scaler.Scale(targets), len(targets)))
	workers := make([]Worker, workerCount)
	for i := range workerCount {
		w := p.factory.NewWorker()
		if w == nil {
			return fmt.Errorf("scanner: worker factory returned nil worker at index %d", i)
		}
		workers[i] = w
	}

	jobs := make(chan netip.AddrPort, workerCount)
	results := make(chan Result, workerCount)

	var wg sync.WaitGroup
	wg.Add(workerCount)
	for _, w := range workers {
		go func(worker Worker) {
			defer wg.Done()
			worker.Work(ctx, jobs, results)
		}(w)
	}

	go func() {
		defer close(jobs)
		for _, target := range targets {
			if ctx.Err() != nil {
				return
			}
			select {
			case jobs <- target:
			case <-ctx.Done():
				return
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	// Drain results unconditionally on the calling goroutine until closed so
	// workers never block on send and all goroutines exit before run returns.
	// Calling onResult here also guarantees sequential, race-free invocation.
	for res := range results {
		if onResult != nil {
			onResult(res)
		}
	}

	return ctx.Err()
}
