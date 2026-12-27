package scanner

import "net/netip"

// WorkerScaler determines the desired number of concurrent workers based on the scan targets.
//
// Contract for implementations:
//   - Scale computes a suggested concurrency count from targets.
//   - Callers (such as Scanner) still clamp the returned value into a safe range
//     before spawning workers.
type WorkerScaler interface {
	Scale(targets []netip.AddrPort) int
}
