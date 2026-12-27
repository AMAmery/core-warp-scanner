package capped

import (
	"net/netip"
	"testing"
)

func TestScaler_Scale(t *testing.T) {
	makeTargets := func(n int) []netip.AddrPort {
		if n < 0 {
			return nil
		}
		targets := make([]netip.AddrPort, n)
		for i := range n {
			targets[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{162, 159, 192, byte(i)}), 2408)
		}
		return targets
	}

	s := New()
	if s == nil {
		t.Fatal("New() returned nil")
	}

	tests := []struct {
		name    string
		targets []netip.AddrPort
		want    int
	}{
		{
			name:    "nil targets",
			targets: nil,
			want:    0,
		},
		{
			name:    "empty targets",
			targets: makeTargets(0),
			want:    0,
		},
		{
			name:    "fewer than DefaultMaxWorkers",
			targets: makeTargets(10),
			want:    10,
		},
		{
			name:    "equal to DefaultMaxWorkers",
			targets: makeTargets(DefaultMaxWorkers),
			want:    DefaultMaxWorkers,
		},
		{
			name:    "more than DefaultMaxWorkers",
			targets: makeTargets(120),
			want:    DefaultMaxWorkers,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.Scale(tc.targets); got != tc.want {
				t.Errorf("Scale(len=%d) = %d, want %d", len(tc.targets), got, tc.want)
			}
		})
	}
}
