package stratified

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"core-warp-scanner/generator"
)

// SubnetBlock represents a single /24 IPv4 subnet block of 256 IPs.
type SubnetBlock struct {
	prefix netip.Prefix
}

// Prefix returns the underlying netip.Prefix.
func (s SubnetBlock) Prefix() netip.Prefix {
	return s.prefix
}

// String returns the subnet block in canonical CIDR notation.
func (s SubnetBlock) String() string {
	return s.prefix.String()
}

// HostAt returns the HostIP at the given host offset (0..255) within the /24 block.
func (s SubnetBlock) HostAt(offset uint8) generator.HostIP {
	octets := s.prefix.Addr().As4()
	octets[3] = offset
	return generator.NewHostIP(netip.AddrFrom4(octets))
}

// splitTo24 splits a valid IPv4 CIDR with mask <= 24 into its constituent /24 SubnetBlock instances.
func splitTo24(c generator.CIDR) ([]SubnetBlock, error) {
	prefix := c.Prefix()
	if !prefix.IsValid() {
		return nil, fmt.Errorf("invalid CIDR prefix")
	}
	if !c.IsV4() {
		return nil, fmt.Errorf("cannot split non-IPv4 CIDR %s into /24 subnets", prefix)
	}
	mask := c.Mask()
	if mask > 24 {
		return nil, fmt.Errorf("CIDR %s has mask /%d greater than /24", prefix, mask)
	}

	startIP := prefix.Masked().Addr()
	ipBytes := startIP.As4()
	startUint := binary.BigEndian.Uint32(ipBytes[:])
	numSubnets := 1 << (24 - mask)

	subnets := make([]SubnetBlock, 0, numSubnets)
	for i := 0; i < numSubnets; i++ {
		currentUint := startUint + uint32(i)*(1<<8)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], currentUint)
		addr := netip.AddrFrom4(b)
		subnets = append(subnets, SubnetBlock{
			prefix: netip.PrefixFrom(addr, 24),
		})
	}

	return subnets, nil
}
