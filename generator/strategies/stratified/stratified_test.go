package stratified

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"core-warp-scanner/generator"
)

func TestStrategy_InterfaceImplementation(t *testing.T) {
	var _ generator.SelectionStrategy = (*Strategy)(nil)

	if s := New(); s == nil {
		t.Fatal("expected New() to return non-nil *Strategy")
	}

	rng := rand.New(rand.NewPCG(1, 2))
	if s := newWithRand(rng); s == nil {
		t.Fatal("expected newWithRand() to return non-nil *Strategy")
	}
}

func TestStrategy_Select_InvalidInput(t *testing.T) {
	var ipRanges = []generator.CIDR(nil)
	ports := []uint16{2408}
	count := 1

	s := newWithRand(rand.New(rand.NewPCG(10, 20)))
	endpoints, err := s.Select(ipRanges, ports, count)
	if err == nil {
		t.Fatalf("expected error, got nil (endpoints: %v)", endpoints)
	}
	if endpoints != nil {
		t.Errorf("expected nil endpoints on error, got %v", endpoints)
	}

	t.Logf("ranges=%v ports=%v count=%d -> endpoints=%d err=%q", ipRanges, ports, count, len(endpoints), err)
}

func TestStrategy_Select_InvalidInputs(t *testing.T) {
	validRanges := []generator.CIDR{generator.MustParseCIDR("162.159.192.0/24")}
	validPorts := []uint16{2408}

	tests := []struct {
		name     string
		ipRanges []generator.CIDR
		ports    []uint16
		count    int
	}{
		{
			name:     "nil ipRanges",
			ipRanges: nil,
			ports:    validPorts,
			count:    1,
		},
		{
			name:     "empty ipRanges",
			ipRanges: []generator.CIDR{},
			ports:    validPorts,
			count:    1,
		},
		{
			name:     "nil ports",
			ipRanges: validRanges,
			ports:    nil,
			count:    1,
		},
		{
			name:     "empty ports",
			ipRanges: validRanges,
			ports:    []uint16{},
			count:    1,
		},
		{
			name:     "zero count",
			ipRanges: validRanges,
			ports:    validPorts,
			count:    0,
		},
		{
			name:     "negative count",
			ipRanges: validRanges,
			ports:    validPorts,
			count:    -5,
		},
		{
			name:     "invalid zero-value CIDR",
			ipRanges: []generator.CIDR{{}},
			ports:    validPorts,
			count:    1,
		},
		{
			name:     "IPv6 CIDR unsupported by /24 stratification",
			ipRanges: []generator.CIDR{generator.MustParseCIDR("2606:4700:d0::/48")},
			ports:    validPorts,
			count:    1,
		},
		{
			name:     "IPv4 CIDR smaller than /24",
			ipRanges: []generator.CIDR{generator.MustParseCIDR("192.168.1.0/25")},
			ports:    validPorts,
			count:    1,
		},
		{
			name: "mixed valid and invalid CIDRs",
			ipRanges: []generator.CIDR{
				generator.MustParseCIDR("162.159.192.0/24"),
				generator.MustParseCIDR("10.0.0.1/32"),
			},
			ports: validPorts,
			count: 1,
		},
	}

	s := newWithRand(rand.New(rand.NewPCG(10, 20)))
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			endpoints, err := s.Select(tc.ipRanges, tc.ports, tc.count)
			if err == nil {
				t.Fatalf("expected error, got nil (endpoints: %v)", endpoints)
			}
			if endpoints != nil {
				t.Errorf("expected nil endpoints on error, got %v", endpoints)
			}

			t.Logf("ranges=%v ports=%v count=%d -> endpoints=%d err=%q", tc.ipRanges, tc.ports, tc.count, len(endpoints), err)
		})
	}
}

func TestStrategy_Select_NormalStratification(t *testing.T) {
	ipRanges := []generator.CIDR{
		generator.MustParseCIDR("188.114.96.0/20"),  // 16 /24 blocks
		generator.MustParseCIDR("162.159.192.0/24"), // 1 /24 block
	}
	ports := []uint16{2408, 500, 1701}

	for _, count := range []int{1, 10, 17} {
		s := newWithRand(rand.New(rand.NewPCG(42, uint64(count))))
		endpoints, err := s.Select(ipRanges, ports, count)
		if err != nil {
			t.Fatalf("count=%d: unexpected error: %v", count, err)
		}
		if len(endpoints) != count {
			t.Fatalf("count=%d: expected %d endpoints, got %d", count, count, len(endpoints))
		}
		t.Logf("count=%d ranges=%v -> endpoints(%d)=%s", count, ipRanges, len(endpoints), formatEndpointPreview(endpoints, 3))

		seenBlocks := make(map[netip.Prefix]bool, count)
		for _, ep := range endpoints {
			assertValidEndpoint(t, ep, ipRanges, ports)

			blockPrefix := netip.PrefixFrom(ep.HostIP().Addr(), 24).Masked()
			if seenBlocks[blockPrefix] {
				t.Fatalf("count=%d: duplicate /24 block %s in normal case; stratification violated", count, blockPrefix)
			}
			seenBlocks[blockPrefix] = true
		}
	}
}

func TestStrategy_Select_OverflowRoundRobinAndUniqueness(t *testing.T) {
	ipRanges := []generator.CIDR{
		generator.MustParseCIDR("188.114.96.0/23"),  // 2 /24 blocks
		generator.MustParseCIDR("162.159.192.0/24"), // 1 /24 block
	}
	ports := []uint16{2408, 4500}
	const totalBlocks = 3
	const count = 10

	s := newWithRand(rand.New(rand.NewPCG(7, 11)))
	endpoints, err := s.Select(ipRanges, ports, count)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(endpoints) != count {
		t.Fatalf("expected %d endpoints, got %d", count, len(endpoints))
	}

	// Verify round-robin rounds: each full round of 3 endpoints touches all 3 distinct /24 blocks.
	for roundStart := 0; roundStart+totalBlocks <= len(endpoints); roundStart += totalBlocks {
		roundBlocks := make(map[netip.Prefix]bool, totalBlocks)
		for i := 0; i < totalBlocks; i++ {
			ep := endpoints[roundStart+i]
			assertValidEndpoint(t, ep, ipRanges, ports)
			blockPrefix := netip.PrefixFrom(ep.HostIP().Addr(), 24).Masked()
			if roundBlocks[blockPrefix] {
				t.Fatalf("round starting at %d repeated /24 block %s", roundStart, blockPrefix)
			}
			roundBlocks[blockPrefix] = true
		}
	}
	assertValidEndpoint(t, endpoints[len(endpoints)-1], ipRanges, ports)

	// Verify zero duplicate IPs across the full result and balanced block counts.
	seenIPs := make(map[netip.Addr]bool, count)
	blockCounts := make(map[netip.Prefix]int, totalBlocks)
	for _, ep := range endpoints {
		addr := ep.HostIP().Addr()
		if seenIPs[addr] {
			t.Fatalf("duplicate IP %s generated", addr)
		}
		seenIPs[addr] = true
		blockCounts[netip.PrefixFrom(addr, 24).Masked()]++
	}
	for block, n := range blockCounts {
		if n < 3 || n > 4 {
			t.Errorf("expected round-robin count 3 or 4 for block %s, got %d", block, n)
		}
	}
}

func TestStrategy_Select_ExactAndCappedCapacity(t *testing.T) {
	t.Run("single /24 full capacity 256", func(t *testing.T) {
		ipRanges := []generator.CIDR{generator.MustParseCIDR("162.159.192.0/24")}
		ports := []uint16{2408}

		s := newWithRand(rand.New(rand.NewPCG(99, 100)))
		endpoints, err := s.Select(ipRanges, ports, 256)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(endpoints) != 256 {
			t.Fatalf("expected 256 endpoints, got %d", len(endpoints))
		}

		var seenOffsets [256]bool
		for _, ep := range endpoints {
			assertValidEndpoint(t, ep, ipRanges, ports)
			octets := ep.HostIP().Addr().As4()
			if seenOffsets[octets[3]] {
				t.Fatalf("duplicate host offset %d", octets[3])
			}
			seenOffsets[octets[3]] = true
		}
		for offset, ok := range seenOffsets {
			if !ok {
				t.Fatalf("missing host offset %d in full /24 extraction", offset)
			}
		}
	})

	t.Run("count exceeding capacity is capped at blocks*256", func(t *testing.T) {
		ipRanges := []generator.CIDR{generator.MustParseCIDR("188.114.96.0/23")} // 2 /24 blocks = 512 IPs
		ports := []uint16{2408, 854}

		s := newWithRand(rand.New(rand.NewPCG(55, 66)))
		endpoints, err := s.Select(ipRanges, ports, 1000)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(endpoints) != 512 {
			t.Fatalf("expected output capped at 512 endpoints, got %d", len(endpoints))
		}

		seenIPs := make(map[netip.Addr]bool, 512)
		for _, ep := range endpoints {
			assertValidEndpoint(t, ep, ipRanges, ports)
			addr := ep.HostIP().Addr()
			if seenIPs[addr] {
				t.Fatalf("duplicate IP %s in capped output", addr)
			}
			seenIPs[addr] = true
		}
	})
}

func TestStrategy_Select_DeterministicAndNonMutating(t *testing.T) {
	ipRanges := []generator.CIDR{
		generator.MustParseCIDR("188.114.96.0/22"),
		generator.MustParseCIDR("162.159.192.0/24"),
	}
	origRanges := slices.Clone(ipRanges)

	ports := []uint16{2408, 500, 1701, 4500}
	origPorts := slices.Clone(ports)

	s1 := newWithRand(rand.New(rand.NewPCG(12345, 67890)))
	s2 := newWithRand(rand.New(rand.NewPCG(12345, 67890)))

	res1, err := s1.Select(ipRanges, ports, 20)
	if err != nil {
		t.Fatalf("unexpected error from s1: %v", err)
	}
	res2, err := s2.Select(ipRanges, ports, 20)
	if err != nil {
		t.Fatalf("unexpected error from s2: %v", err)
	}

	if !slices.Equal(ipRanges, origRanges) {
		t.Fatalf("caller ipRanges slice was mutated: got %v, want %v", ipRanges, origRanges)
	}
	if !slices.Equal(ports, origPorts) {
		t.Fatalf("caller ports slice was mutated: got %v, want %v", ports, origPorts)
	}
	if !slices.Equal(res1, res2) {
		t.Fatalf("expected deterministic identical endpoints for identical seeds")
	}

	// Verify port pairing distributes across configured ports.
	seenPorts := make(map[uint16]bool, len(ports))
	for _, ep := range res1 {
		seenPorts[ep.Port()] = true
	}
	for _, p := range ports {
		if !seenPorts[p] {
			t.Errorf("expected port %d to appear across 20 deterministic samples", p)
		}
	}
}

func TestStrategy_New_ConcurrentStateless(t *testing.T) {
	s := New()
	ipRanges := []generator.CIDR{
		generator.MustParseCIDR("188.114.96.0/22"),  // 4 /24 blocks
		generator.MustParseCIDR("162.159.192.0/24"), // 1 /24 block
	}
	ports := []uint16{2408, 500}

	const workers = 8
	const count = 25

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			endpoints, err := s.Select(ipRanges, ports, count)
			if err != nil {
				t.Errorf("concurrent Select failed: %v", err)
				return
			}
			if len(endpoints) != count {
				t.Errorf("expected %d endpoints, got %d", count, len(endpoints))
				return
			}
			seenIPs := make(map[netip.Addr]bool, count)
			for _, ep := range endpoints {
				assertValidEndpoint(t, ep, ipRanges, ports)
				addr := ep.HostIP().Addr()
				if seenIPs[addr] {
					t.Errorf("duplicate IP %s in single Select call", addr)
					return
				}
				seenIPs[addr] = true
			}
		}()
	}
	wg.Wait()
}

func assertValidEndpoint(t *testing.T, ep generator.Endpoint, ipRanges []generator.CIDR, ports []uint16) {
	t.Helper()

	addr := ep.HostIP().Addr()
	if !addr.IsValid() || !addr.Is4() {
		t.Fatalf("expected valid IPv4 HostIP, got %v", addr)
	}

	contained := false
	for _, r := range ipRanges {
		if r.Prefix().Contains(addr) {
			contained = true
			break
		}
	}
	if !contained {
		t.Fatalf("endpoint IP %s is not contained in input ipRanges %v", addr, ipRanges)
	}

	if !slices.Contains(ports, ep.Port()) {
		t.Fatalf("endpoint port %d is not in allowed ports %v", ep.Port(), ports)
	}
}

func formatEndpointPreview(endpoints []generator.Endpoint, limit int) string {
	n := min(limit, len(endpoints))
	parts := make([]string, n)
	for i := range n {
		parts[i] = endpoints[i].String()
	}
	if len(endpoints) <= limit {
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return fmt.Sprintf("[%s, ... (+%d more)]", strings.Join(parts, ", "), len(endpoints)-limit)
}
