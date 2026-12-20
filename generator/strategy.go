package generator

// SelectionStrategy defines the Layer 2 abstraction for IP selection algorithms
// that produce target IP:Port endpoints from parent CIDR ranges and ports.
//
// Contract for implementations:
//   - ipRanges: the list of parent CIDR ranges (supplied by CIDRSource).
//   - ports: the list of user-configured WARP target ports (uint16).
//   - count: the target number of endpoints requested by the user.
//   - Implementations must be synchronous and must NOT spawn goroutines or manage
//     channels (concurrency and streaming belong to the outer engine layer).
//   - Implementations should return an explicit error for invalid inputs
//     (e.g., empty ipRanges, empty ports, or count <= 0).
type SelectionStrategy interface {
	Select(ipRanges []CIDR, ports []uint16, count int) ([]Endpoint, error)
}
