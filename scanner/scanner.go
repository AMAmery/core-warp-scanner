package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

// Scanner executes concurrent target evaluations using a WorkerFactory and WorkerScaler.
type Scanner struct {
	factory WorkerFactory
	scaler  WorkerScaler
}

// New constructs a Scanner backed by the provided WorkerFactory and WorkerScaler.
func New(factory WorkerFactory, scaler WorkerScaler) (*Scanner, error) {
	if factory == nil {
		return nil, errors.New("scanner: worker factory must not be nil")
	}
	if scaler == nil {
		return nil, errors.New("scanner: worker scaler must not be nil")
	}
	return &Scanner{
		factory: factory,
		scaler:  scaler,
	}, nil
}

// Scan evaluates all targets concurrently using a scaled pool of dedicated Workers
// and returns the collected results along with any context cancellation error.
func (s *Scanner) Scan(ctx context.Context, targets []netip.AddrPort) ([]Result, error) {
	if ctx == nil {
		return nil, errors.New("scanner: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, nil
	}

	workerCount := max(1, min(s.scaler.Scale(targets), len(targets)))
	workers := make([]Worker, workerCount)
	for i := range workerCount {
		w := s.factory.NewWorker()
		if w == nil {
			return nil, fmt.Errorf("scanner: worker factory returned nil worker at index %d", i)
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

	collected := make([]Result, 0, len(targets))
	for res := range results {
		collected = append(collected, res)
	}

	return collected, ctx.Err()
}
