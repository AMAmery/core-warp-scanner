package scanner

import (
	"context"
	"net/netip"
)

// Worker consumes targets from jobs, evaluates them, and emits results.
// Implementations must be synchronous (must not spawn goroutines or close channels).
//
// Contract for implementations:
//   - Scanner owns goroutine lifecycles, sync.WaitGroup tracking, and channel closing.
//   - Receive-only jobs and send-only results enforce channel ownership at compile time.
//   - Each goroutine receives its own distinct Worker instance from WorkerFactory,
//     enabling future per-worker state without breaking the interface.
type Worker interface {
	Work(ctx context.Context, jobs <-chan netip.AddrPort, results chan<- Result)
}

// WorkerFactory creates a dedicated Worker instance for each concurrent worker goroutine.
type WorkerFactory interface {
	NewWorker() Worker
}
