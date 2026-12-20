package generator

import (
	"fmt"
	"net/netip"
	"strings"
)

// CIDR represents a parent network range parsed from input files.
type CIDR struct {
	prefix netip.Prefix
}

// ParseCIDR parses and strictly validates a raw CIDR string using netip.ParsePrefix.
func ParseCIDR(raw string) (CIDR, error) {
	trimmed := strings.TrimSpace(raw)
	prefix, err := netip.ParsePrefix(trimmed)
	if err != nil {
		return CIDR{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
	}
	return CIDR{prefix: prefix.Masked()}, nil
}

// MustParseCIDR parses a raw CIDR string and panics if invalid.
func MustParseCIDR(raw string) CIDR {
	c, err := ParseCIDR(raw)
	if err != nil {
		panic(err)
	}
	return c
}

// IsV4 returns true if the CIDR is an IPv4 network.
func (c CIDR) IsV4() bool {
	return c.prefix.Addr().Is4()
}

// Mask returns the prefix length (bits) of the CIDR.
func (c CIDR) Mask() int {
	return c.prefix.Bits()
}

// String returns the CIDR in canonical CIDR notation.
func (c CIDR) String() string {
	return c.prefix.String()
}

// Prefix returns the underlying netip.Prefix.
func (c CIDR) Prefix() netip.Prefix {
	return c.prefix
}

// MarshalText implements encoding.TextMarshaler.
func (c CIDR) MarshalText() ([]byte, error) {
	return c.prefix.MarshalText()
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (c *CIDR) UnmarshalText(text []byte) error {
	trimmed := strings.TrimSpace(string(text))
	prefix, err := netip.ParsePrefix(trimmed)
	if err != nil {
		return err
	}
	c.prefix = prefix.Masked()
	return nil
}

// HostIP represents a single scannable IP address.
type HostIP struct {
	addr netip.Addr
}

// NewHostIP creates a HostIP from a netip.Addr.
func NewHostIP(addr netip.Addr) HostIP {
	return HostIP{addr: addr}
}

// ParseHostIP parses an IP address string into a HostIP.
func ParseHostIP(raw string) (HostIP, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return HostIP{}, fmt.Errorf("invalid IP address %q: %w", raw, err)
	}
	return HostIP{addr: addr}, nil
}

// Addr returns the underlying netip.Addr.
func (h HostIP) Addr() netip.Addr {
	return h.addr
}

// String returns the string representation of the IP address.
func (h HostIP) String() string {
	return h.addr.String()
}

// WithPort returns the IP address combined with the specified port as a string (e.g. "1.1.1.1:2408" or "[2606:4700::1]:2408").
func (h HostIP) WithPort(port uint16) string {
	return netip.AddrPortFrom(h.addr, port).String()
}

// Endpoint represents a scannable IP:Port target pair.
type Endpoint struct {
	addrPort netip.AddrPort
}

// NewEndpoint creates an Endpoint from a HostIP and a port.
func NewEndpoint(ip HostIP, port uint16) Endpoint {
	return Endpoint{addrPort: netip.AddrPortFrom(ip.Addr(), port)}
}

// HostIP returns the IP address of the endpoint as a HostIP.
func (e Endpoint) HostIP() HostIP {
	return NewHostIP(e.addrPort.Addr())
}

// Port returns the port number of the endpoint.
func (e Endpoint) Port() uint16 {
	return e.addrPort.Port()
}

// AddrPort returns the underlying netip.AddrPort.
func (e Endpoint) AddrPort() netip.AddrPort {
	return e.addrPort
}

// String returns the string representation of the endpoint (e.g. "1.1.1.1:2408" or "[2606:4700::1]:2408").
func (e Endpoint) String() string {
	return e.addrPort.String()
}
