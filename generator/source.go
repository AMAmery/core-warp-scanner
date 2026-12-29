package generator

import (
	"bufio"
	"embed"
	"fmt"
	"io"
	"io/fs"
	"strings"
)

// CIDRSource defines the abstraction for providing IPv4 and IPv6 CIDR ranges.
type CIDRSource interface {
	GetIPv4() ([]CIDR, error)
	GetIPv6() ([]CIDR, error)
}

//go:embed assets/ipv4.txt
//go:embed assets/ipv6.txt
var embeddedAssets embed.FS

var assetFS fs.FS = embeddedAssets

// assetPaths defines the embedded asset file paths.
var assetPaths = struct {
	ipv4 string
	ipv6 string
}{
	ipv4: "assets/ipv4.txt",
	ipv6: "assets/ipv6.txt",
}

// AssetSource implements CIDRSource by reading IP ranges from embedded asset files.
type AssetSource struct{}

// Ensure AssetSource implements CIDRSource at compile time.
var _ CIDRSource = AssetSource{}

// NewAssetSource returns an AssetSource backed by the embedded CIDR assets.
func NewAssetSource() AssetSource {
	return AssetSource{}
}

// GetIPv4 reads and returns IPv4 addresses/prefixes from the embedded IPv4 asset file.
func (AssetSource) GetIPv4() ([]CIDR, error) {
	return readLines(assetFS, assetPaths.ipv4, true)
}

// GetIPv6 reads and returns IPv6 addresses/prefixes from the embedded IPv6 asset file.
func (AssetSource) GetIPv6() ([]CIDR, error) {
	return readLines(assetFS, assetPaths.ipv6, false)
}

// readLines opens path from fsys and parses each non-empty, non-comment line as a CIDR.
func readLines(fsys fs.FS, path string, expectV4 bool) ([]CIDR, error) {
	file, err := fsys.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open asset file %q: %w", path, err)
	}
	defer file.Close()

	return parseCIDRs(file, path, expectV4)
}

// parseCIDRs reads lines from r, parsing non-empty lines into CIDR instances
// and validating that each CIDR matches the expected IP version.
func parseCIDRs(r io.Reader, path string, expectV4 bool) ([]CIDR, error) {
	var cidrs []CIDR
	scanner := bufio.NewScanner(r)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		cidr, err := ParseCIDR(line)
		if err != nil {
			return nil, fmt.Errorf("line %d in %q: failed to parse CIDR %q: %w", lineNum, path, line, err)
		}

		if cidr.IsV4() != expectV4 {
			expected := "IPv6"
			if expectV4 {
				expected = "IPv4"
			}
			return nil, fmt.Errorf("line %d in %q: expected %s CIDR, got %q", lineNum, path, expected, line)
		}

		cidrs = append(cidrs, cidr)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading asset file %q: %w", path, err)
	}

	return cidrs, nil
}
