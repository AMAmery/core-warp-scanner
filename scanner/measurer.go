package scanner

import (
	"context"
	"net/netip"
)

// Measurer defines the abstraction for evaluating a single target endpoint and
// producing an aggregated Result.
//
// Contract for implementations:
//   - Implementations compose a Prober (typically injected via a constructor),
//     perform one or more probes against target, and aggregate latency and
//     packet loss metrics into a Result.
//   - Probe failures for an unreachable target should be captured inside Result
//     (via Err and PacketLoss) rather than returned as a separate error.
//   - Implementations must be synchronous (no worker pools or channels) and safe
//     for concurrent use by multiple workers.
type Measurer interface {
	Measure(ctx context.Context, target netip.AddrPort) Result
}
