package generator

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestAssetSource_InterfaceImplementation(t *testing.T) {
	var _ CIDRSource = &AssetSource{}
	var _ CIDRSource = AssetSource{}
	var _ CIDRSource = NewAssetSource()
}

func TestAssetSource_GetIPv4(t *testing.T) {
	source := NewAssetSource()

	cidrs, err := source.GetIPv4()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if len(cidrs) == 0 {
		t.Fatal("expected non-empty list of IPv4 CIDR ranges")
	}

	if len(cidrs) != 7 {
		t.Errorf("expected 7 IPv4 ranges, got %d", len(cidrs))
	}

	// Verify first entry from assets/ipv4.txt (162.159.192.0/24)
	first := cidrs[0]
	if first.String() != "162.159.192.0/24" {
		t.Errorf("expected first CIDR to be %q, got %q", "162.159.192.0/24", first.String())
	}
	if first.Mask() != 24 {
		t.Errorf("expected first Mask to be 24, got %d", first.Mask())
	}
	if !first.IsV4() {
		t.Errorf("expected first IsV4 to be true, got %v", first.IsV4())
	}

	for i, c := range cidrs {
		if !c.IsV4() {
			t.Errorf("entry %d (%s) expected IsV4 to be true", i, c.String())
		}
		if c.Mask() <= 0 {
			t.Errorf("entry %d (%s) expected positive Mask, got %d", i, c.String(), c.Mask())
		}
	}
}

func TestAssetSource_GetIPv6(t *testing.T) {
	source := NewAssetSource()

	cidrs, err := source.GetIPv6()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if len(cidrs) == 0 {
		t.Fatal("expected non-empty list of IPv6 CIDR ranges")
	}

	if len(cidrs) != 2 {
		t.Errorf("expected 2 IPv6 ranges, got %d", len(cidrs))
	}

	// Verify first entry from assets/ipv6.txt (2606:4700:d0::/48)
	first := cidrs[0]
	if first.String() != "2606:4700:d0::/48" {
		t.Errorf("expected first CIDR to be %q, got %q", "2606:4700:d0::/48", first.String())
	}
	if first.Mask() != 48 {
		t.Errorf("expected first Mask to be 48, got %d", first.Mask())
	}
	if first.IsV4() {
		t.Errorf("expected first IsV4 to be false, got %v", first.IsV4())
	}

	for i, c := range cidrs {
		if c.IsV4() {
			t.Errorf("entry %d (%s) expected IsV4 to be false", i, c.String())
		}
		if c.Mask() <= 0 {
			t.Errorf("entry %d (%s) expected positive Mask, got %d", i, c.String(), c.Mask())
		}
	}
}

func TestAssetSource_IndependentOfWorkingDirectory(t *testing.T) {
	t.Chdir(t.TempDir())

	source := NewAssetSource()
	v4s, err := source.GetIPv4()
	if err != nil {
		t.Fatalf("GetIPv4 from unrelated cwd failed: %v", err)
	}
	if len(v4s) != 7 {
		t.Errorf("expected 7 IPv4 ranges, got %d", len(v4s))
	}

	v6s, err := source.GetIPv6()
	if err != nil {
		t.Fatalf("GetIPv6 from unrelated cwd failed: %v", err)
	}
	if len(v6s) != 2 {
		t.Errorf("expected 2 IPv6 ranges, got %d", len(v6s))
	}
}

func TestAssetSource_CustomAssetFS(t *testing.T) {
	origFS := assetFS
	origPaths := assetPaths
	defer func() {
		assetFS = origFS
		assetPaths = origPaths
	}()

	assetFS = fstest.MapFS{
		"custom_v4.txt": &fstest.MapFile{
			Data: []byte("# Comment\n1.1.1.0/24\n\n1.0.0.0/24\n"),
		},
		"custom_v6.txt": &fstest.MapFile{
			Data: []byte("# IPv6 Comment\n2606:4700::/32\n"),
		},
	}
	assetPaths.ipv4 = "custom_v4.txt"
	assetPaths.ipv6 = "custom_v6.txt"

	source := AssetSource{}

	v4s, err := source.GetIPv4()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(v4s) != 2 {
		t.Fatalf("expected 2 v4 entries, got %d", len(v4s))
	}
	if v4s[0].String() != "1.1.1.0/24" || v4s[0].Mask() != 24 || !v4s[0].IsV4() {
		t.Errorf("unexpected first v4 entry: %+v", v4s[0])
	}
	if v4s[1].String() != "1.0.0.0/24" || v4s[1].Mask() != 24 || !v4s[1].IsV4() {
		t.Errorf("unexpected second v4 entry: %+v", v4s[1])
	}

	v6s, err := source.GetIPv6()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(v6s) != 1 {
		t.Fatalf("expected 1 v6 entry, got %d", len(v6s))
	}
	if v6s[0].String() != "2606:4700::/32" || v6s[0].Mask() != 32 || v6s[0].IsV4() {
		t.Errorf("unexpected v6 entry: %+v", v6s[0])
	}
}

func TestAssetSource_FileNotFound(t *testing.T) {
	origFS := assetFS
	origPaths := assetPaths
	defer func() {
		assetFS = origFS
		assetPaths = origPaths
	}()

	assetFS = fstest.MapFS{}
	assetPaths.ipv4 = "non_existent_v4.txt"
	assetPaths.ipv6 = "non_existent_v6.txt"

	source := AssetSource{}

	if _, err := source.GetIPv4(); err == nil {
		t.Error("expected error for non-existent IPv4 file, got nil")
	}

	if _, err := source.GetIPv6(); err == nil {
		t.Error("expected error for non-existent IPv6 file, got nil")
	}
}

func TestAssetSource_InvalidCIDRAndVersionValidation(t *testing.T) {
	origFS := assetFS
	origPaths := assetPaths
	defer func() {
		assetFS = origFS
		assetPaths = origPaths
	}()

	assetFS = fstest.MapFS{
		"invalid.txt": &fstest.MapFile{
			Data: []byte("1.1.1.0/24\ninvalid-cidr-line\n"),
		},
		"wrong_v4.txt": &fstest.MapFile{
			Data: []byte("2606:4700::/32\n"),
		},
		"wrong_v6.txt": &fstest.MapFile{
			Data: []byte("1.1.1.0/24\n"),
		},
	}

	source := AssetSource{}

	assetPaths.ipv4 = "invalid.txt"
	if _, err := source.GetIPv4(); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("expected line 2 parse error, got %v", err)
	}

	assetPaths.ipv4 = "wrong_v4.txt"
	if _, err := source.GetIPv4(); err == nil || !strings.Contains(err.Error(), "expected IPv4") {
		t.Errorf("expected IPv4 version mismatch error, got %v", err)
	}

	assetPaths.ipv6 = "wrong_v6.txt"
	if _, err := source.GetIPv6(); err == nil || !strings.Contains(err.Error(), "expected IPv6") {
		t.Errorf("expected IPv6 version mismatch error, got %v", err)
	}
}
