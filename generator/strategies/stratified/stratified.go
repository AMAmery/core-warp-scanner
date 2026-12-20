package stratified

import (
	"fmt"
	"math"
	"math/rand/v2"

	"core-warp-scanner/generator"
)

const hostsPerBlock = 256

// Strategy implements generator.SelectionStrategy using Stratified /24 Sampling.
type Strategy struct {
	rng *rand.Rand
}

// Ensure Strategy implements generator.SelectionStrategy at compile time.
var _ generator.SelectionStrategy = (*Strategy)(nil)

// New creates a stateless Stratified /24 Strategy backed by math/rand/v2.
func New() *Strategy {
	return &Strategy{}
}

// newWithRand creates a Strategy using the provided PRNG for deterministic unit testing.
func newWithRand(rng *rand.Rand) *Strategy {
	return &Strategy{rng: rng}
}

// Select selects up to count endpoints distributed across shuffled /24 blocks
// derived from ipRanges, pairing each unique HostIP with a randomly chosen port.
func (s *Strategy) Select(ipRanges []generator.CIDR, ports []uint16, count int) ([]generator.Endpoint, error) {
	if len(ipRanges) == 0 {
		return nil, fmt.Errorf("ipRanges must not be empty")
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("ports must not be empty")
	}
	if count <= 0 {
		return nil, fmt.Errorf("count must be positive, got %d", count)
	}

	blocks, err := collectBlocks(ipRanges)
	if err != nil {
		return nil, err
	}

	rng := s.activeRand()
	rng.Shuffle(len(blocks), func(i, j int) {
		blocks[i], blocks[j] = blocks[j], blocks[i]
	})

	if count <= len(blocks) {
		return selectNormal(blocks, ports, count, rng), nil
	}
	return selectOverflow(blocks, ports, count, rng), nil
}

func (s *Strategy) activeRand() *rand.Rand {
	if s != nil && s.rng != nil {
		return s.rng
	}
	// Create a fresh per-call generator so Select remains stateless and safe for concurrent callers.
	return rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
}

func collectBlocks(ipRanges []generator.CIDR) ([]SubnetBlock, error) {
	var blocks []SubnetBlock
	for _, cidr := range ipRanges {
		split, err := splitTo24(cidr)
		if err != nil {
			return nil, fmt.Errorf("failed to split CIDR %s: %w", cidr, err)
		}
		blocks = append(blocks, split...)
	}
	return blocks, nil
}

func selectNormal(blocks []SubnetBlock, ports []uint16, count int, rng *rand.Rand) []generator.Endpoint {
	endpoints := make([]generator.Endpoint, 0, count)
	for i := 0; i < count; i++ {
		offset := uint8(rng.IntN(hostsPerBlock))
		endpoints = append(endpoints, buildEndpoint(blocks[i], offset, ports, rng))
	}
	return endpoints
}

func selectOverflow(blocks []SubnetBlock, ports []uint16, count int, rng *rand.Rand) []generator.Endpoint {
	target := count
	if len(blocks) <= math.MaxInt/hostsPerBlock {
		if maxCapacity := len(blocks) * hostsPerBlock; target > maxCapacity {
			target = maxCapacity
		}
	}

	// Track per-block unused offsets via partial Fisher-Yates so round-robin draws
	// never produce duplicate hosts within any block.
	var baseOffsets [hostsPerBlock]uint8
	for i := range baseOffsets {
		baseOffsets[i] = uint8(i)
	}
	decks := make([][hostsPerBlock]uint8, len(blocks))
	for i := range decks {
		decks[i] = baseOffsets
	}

	endpoints := make([]generator.Endpoint, 0, target)
	for round := 0; round < hostsPerBlock && len(endpoints) < target; round++ {
		remaining := hostsPerBlock - round
		for bIdx := range blocks {
			if len(endpoints) == target {
				break
			}
			swapIdx := round + rng.IntN(remaining)
			decks[bIdx][round], decks[bIdx][swapIdx] = decks[bIdx][swapIdx], decks[bIdx][round]

			endpoints = append(endpoints, buildEndpoint(blocks[bIdx], decks[bIdx][round], ports, rng))
		}
	}
	return endpoints
}

func buildEndpoint(block SubnetBlock, offset uint8, ports []uint16, rng *rand.Rand) generator.Endpoint {
	ip := block.HostAt(offset)
	port := ports[rng.IntN(len(ports))]
	return generator.NewEndpoint(ip, port)
}
