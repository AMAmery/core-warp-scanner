package generator

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CIDRSource defines the abstraction for providing IPv4 and IPv6 CIDR ranges.
type CIDRSource interface {
	GetIPv4() ([]CIDR, error)
	GetIPv6() ([]CIDR, error)
}

// assetPaths defines the asset file paths as a private struct (similar to an object in Kotlin).
var assetPaths = struct {
	ipv4 string
	ipv6 string
}{
	ipv4: "assets/ipv4.txt",
	ipv6: "assets/ipv6.txt",
}

// AssetSource implements CIDRSource by reading IP addresses from text asset files.
type AssetSource struct{}

// Ensure AssetSource implements CIDRSource at compile time.
var _ CIDRSource = AssetSource{}

// GetIPv4 reads and returns IPv4 addresses/prefixes from the configured IPv4 asset file.
func (AssetSource) GetIPv4() ([]CIDR, error) {
	return readLines(assetPaths.ipv4, true)
}

// GetIPv6 reads and returns IPv6 addresses/prefixes from the configured IPv6 asset file.
func (AssetSource) GetIPv6() ([]CIDR, error) {
	return readLines(assetPaths.ipv6, false)
}

// readLines reads a file line by line, parsing non-empty lines into CIDR instances
// and validating that each CIDR matches the expected IP version.
func readLines(path string, expectV4 bool) ([]CIDR, error) {
	resolvedPath := resolvePath(path)
	file, err := os.Open(resolvedPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open asset file %q: %w", path, err)
	}
	defer file.Close()

	var cidrs []CIDR
	scanner := bufio.NewScanner(file)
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

// resolvePath checks if path exists directly; if not, checks parent directory (useful when running tests from subpackages).
func resolvePath(path string) string {
	if _, err := os.Stat(path); err == nil {
		return path
	}
	parentPath := filepath.Join("..", path)
	if _, err := os.Stat(parentPath); err == nil {
		return parentPath
	}
	return path
}