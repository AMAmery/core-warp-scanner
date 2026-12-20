package generator

import (
	"testing"
)

func TestParseCIDR_Valid(t *testing.T) {
	// IPv4
	v4, err := ParseCIDR("162.159.192.0/24")
	if err != nil {
		t.Fatalf("unexpected error parsing IPv4: %v", err)
	}
	if !v4.IsV4() {
		t.Error("expected IsV4() to be true for IPv4")
	}
	if v4.Mask() != 24 {
		t.Errorf("expected Mask() = 24, got %d", v4.Mask())
	}
	if v4.String() != "162.159.192.0/24" {
		t.Errorf("expected String() = 162.159.192.0/24, got %s", v4.String())
	}

	// IPv6
	v6, err := ParseCIDR("2606:4700:d1::/48")
	if err != nil {
		t.Fatalf("unexpected error parsing IPv6: %v", err)
	}
	if v6.IsV4() {
		t.Error("expected IsV4() to be false for IPv6")
	}
	if v6.Mask() != 48 {
		t.Errorf("expected Mask() = 48, got %d", v6.Mask())
	}
	if v6.String() != "2606:4700:d1::/48" {
		t.Errorf("expected String() = 2606:4700:d1::/48, got %s", v6.String())
	}

	// MustParseCIDR
	mustV4 := MustParseCIDR("1.1.1.0/24")
	if mustV4.String() != "1.1.1.0/24" {
		t.Errorf("unexpected result from MustParseCIDR: %s", mustV4.String())
	}
}

func TestParseCIDR_Invalid(t *testing.T) {
	invalid := []string{
		"",
		"not-a-cidr",
		"192.168.1.1",
		"192.168.1.1/33",
		"999.999.999.999/24",
	}

	for _, raw := range invalid {
		_, err := ParseCIDR(raw)
		if err == nil {
			t.Errorf("expected error for invalid CIDR %q, got nil", raw)
		}
	}
}

func TestHostIP(t *testing.T) {
	// IPv4
	ip4, err := ParseHostIP("1.1.1.1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip4.String() != "1.1.1.1" {
		t.Errorf("expected 1.1.1.1, got %s", ip4.String())
	}
	if ip4.WithPort(2408) != "1.1.1.1:2408" {
		t.Errorf("expected 1.1.1.1:2408, got %s", ip4.WithPort(2408))
	}

	// IPv6
	ip6, err := ParseHostIP("2606:4700::1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip6.String() != "2606:4700::1" {
		t.Errorf("expected 2606:4700::1, got %s", ip6.String())
	}
	if ip6.WithPort(2408) != "[2606:4700::1]:2408" {
		t.Errorf("expected [2606:4700::1]:2408, got %s", ip6.WithPort(2408))
	}
}

