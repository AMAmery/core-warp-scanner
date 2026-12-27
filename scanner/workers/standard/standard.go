package standard

import (
	"context"
	"errors"
	"net/netip"

	"core-warp-scanner/scanner"
)

// Worker implements scanner.Worker by synchronously evaluating targets pulled
// from a shared jobs channel using a scanner.Measurer.
type Worker struct {
	measurer scanner.Measurer
}

var _ scanner.Worker = (*Worker)(nil)

// Work drains targets from jobs until jobs closes or ctx is canceled, sending
// each measurement result to results.
func (w *Worker) Work(ctx context.Context, jobs <-chan netip.AddrPort, results chan<- scanner.Result) {
	if ctx == nil {
		return
	}
	for target := range jobs {
		if ctx.Err() != nil {
			return
		}
		res := w.measurer.Measure(ctx, target)
		results <- res
	}
}

// Factory implements scanner.WorkerFactory by creating dedicated Worker
// instances backed by a shared scanner.Measurer.
type Factory struct {
	measurer scanner.Measurer
}

var _ scanner.WorkerFactory = (*Factory)(nil)

// NewFactory returns a Factory backed by measurer.
func NewFactory(measurer scanner.Measurer) (*Factory, error) {
	if measurer == nil {
		return nil, errors.New("standard worker: measurer must not be nil")
	}
	return &Factory{measurer: measurer}, nil
}

// NewWorker returns a dedicated Worker instance for a single worker goroutine.
func (f *Factory) NewWorker() scanner.Worker {
	return &Worker{measurer: f.measurer}
}
