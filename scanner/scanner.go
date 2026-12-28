package scanner

import (
	"context"
	"errors"
	"net/netip"
)

// Scanner executes concurrent target evaluations via an internal worker pool.
type Scanner struct {
	pool *workerPool
}

// New constructs a Scanner backed by the provided WorkerFactory and WorkerScaler.
func New(factory WorkerFactory, scaler WorkerScaler) (*Scanner, error) {
	pool, err := newWorkerPool(factory, scaler)
	if err != nil {
		return nil, err
	}
	return &Scanner{pool: pool}, nil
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

	collected := make([]Result, 0, len(targets))
	err := s.pool.run(ctx, targets, func(res Result) {
		collected = append(collected, res)
	})
	if err != nil && len(collected) == 0 {
		return nil, err
	}
	return collected, err
}
