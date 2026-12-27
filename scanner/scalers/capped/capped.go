package capped

import (
	"net/netip"

	"core-warp-scanner/scanner"
)

// DefaultMaxWorkers is the upper bound on concurrent workers returned by Scaler.
const DefaultMaxWorkers = 50

// Scaler implements scanner.WorkerScaler by capping worker concurrency at DefaultMaxWorkers.
type Scaler struct{}

var _ scanner.WorkerScaler = (*Scaler)(nil)

// New returns a Scaler capped at DefaultMaxWorkers.
func New() *Scaler {
	return &Scaler{}
}

// Scale returns the desired worker count for targets, capped at DefaultMaxWorkers
// (returning 0 when targets is empty).
func (s *Scaler) Scale(targets []netip.AddrPort) int {
	return min(DefaultMaxWorkers, len(targets))
}
