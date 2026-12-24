package scanner

import (
	"net/netip"
	"time"
)

// Result represents the aggregated measurement outcome of a single target endpoint.
type Result struct {
	Target     netip.AddrPort
	AvgLatency time.Duration
	MinLatency time.Duration
	Jitter     time.Duration
	PacketLoss float64 // Percentage in range [0.0, 100.0]
	Err        error
}

// Reachable returns true when the target responded at least once
// (i.e., Err is nil and PacketLoss is less than 100.0).
func (r Result) Reachable() bool {
	return r.Err == nil && r.PacketLoss < 100.0
}
