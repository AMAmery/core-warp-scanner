package scanner

import (
	"context"
	"net/netip"
	"time"
)

// Prober defines the low-level abstraction for executing a single network probe
// against one target endpoint.
//
// Contract for implementations:
//   - Probe sends a single protocol-specific probe to target and returns the
//     measured round-trip time (RTT) or an error.
//   - Implementations must respect ctx cancellation and deadlines.
//   - Implementations must be safe for concurrent use by multiple goroutines
//     (stateless per call, creating and closing sockets locally).
type Prober interface {
	Probe(ctx context.Context, target netip.AddrPort) (time.Duration, error)
}
