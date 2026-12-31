//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"text/tabwriter"
	"time"

	"core-warp-scanner/generator"
	"core-warp-scanner/generator/strategies/stratified"
	"core-warp-scanner/scanner"
	"core-warp-scanner/scanner/measurers/fixed"
	"core-warp-scanner/scanner/probers/wireguard"
	"core-warp-scanner/scanner/scalers/capped"
	"core-warp-scanner/scanner/workers/standard"
)

const targetCount = 30

var warpPorts = []uint16{2408, 500, 1701, 4500, 854, 908}

func TestLiveWARPScan(t *testing.T) {
	privKey := strings.TrimSpace(os.Getenv("WARP_PRIVATE_KEY"))
	if privKey == "" {
		t.Skip("WARP_PRIVATE_KEY is not set; skipping live WARP integration test")
	}

	reserved, err := parseReserved(os.Getenv("WARP_RESERVED"))
	if err != nil {
		t.Fatalf("invalid WARP_RESERVED: %v", err)
	}

	creds, err := wireguard.ParseCredentials(privKey, wireguard.DefaultWARPPublicKey, reserved)
	if err != nil {
		t.Fatalf("invalid WireGuard credentials: %v", err)
	}

	cidrs, err := generator.NewAssetSource().GetIPv4()
	if err != nil {
		t.Fatalf("load IPv4 CIDRs: %v", err)
	}

	endpoints, err := stratified.New().Select(cidrs, warpPorts, targetCount)
	if err != nil {
		t.Fatalf("select endpoints: %v", err)
	}

	targets := make([]netip.AddrPort, len(endpoints))
	for i, ep := range endpoints {
		targets[i] = ep.AddrPort()
	}

	prober, err := wireguard.New(creds, 1500*time.Millisecond)
	if err != nil {
		t.Fatalf("create wireguard prober: %v", err)
	}

	measurer, err := fixed.New(prober, 2, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("create fixed measurer: %v", err)
	}

	factory, err := standard.NewFactory(measurer)
	if err != nil {
		t.Fatalf("create standard worker factory: %v", err)
	}

	s, err := scanner.New(factory, capped.New())
	if err != nil {
		t.Fatalf("create scanner: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	start := time.Now()
	results, err := s.Scan(ctx, targets)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if len(results) != len(targets) {
		t.Fatalf("len(results) = %d, want %d", len(results), len(targets))
	}

	var reachable []scanner.Result
	var sampleErrs []string
	for _, res := range results {
		if res.Reachable() {
			reachable = append(reachable, res)
			continue
		}
		if res.Err != nil && len(sampleErrs) < 3 {
			sampleErrs = append(sampleErrs, fmt.Sprintf("%s: %v", res.Target, res.Err))
		}
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "Scanned %d/%d targets, %d reachable in %s\n", len(results), len(targets), len(reachable), elapsed.Round(time.Millisecond))
	if len(reachable) > 0 {
		tw := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "TARGET\tAVG LATENCY\tMIN LATENCY\tJITTER\tPACKET LOSS")
		for _, res := range reachable {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%.1f%%\n",
				res.Target,
				res.AvgLatency.Round(time.Microsecond),
				res.MinLatency.Round(time.Microsecond),
				res.Jitter.Round(time.Microsecond),
				res.PacketLoss,
			)
		}
		_ = tw.Flush()
	}
	t.Logf("\n%s", buf.String())

	if len(reachable) == 0 {
		for _, msg := range sampleErrs {
			t.Logf("sample unreachable error: %s", msg)
		}
		t.Fatalf("expected at least 1 reachable WARP endpoint, got 0")
	}
}

func parseReserved(raw string) ([3]byte, error) {
	var reserved [3]byte
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return reserved, nil
	}

	if strings.Contains(trimmed, ",") {
		parts := strings.Split(trimmed, ",")
		if len(parts) != 3 {
			return reserved, fmt.Errorf("WARP_RESERVED must have 3 comma-separated bytes, got %d", len(parts))
		}
		for i, part := range parts {
			val, err := strconv.ParseUint(strings.TrimSpace(part), 10, 8)
			if err != nil {
				return reserved, fmt.Errorf("invalid WARP_RESERVED byte %q: %w", strings.TrimSpace(part), err)
			}
			reserved[i] = byte(val)
		}
		return reserved, nil
	}

	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return reserved, fmt.Errorf("invalid WARP_RESERVED base64: %w", err)
	}
	if len(decoded) != 3 {
		return reserved, fmt.Errorf("invalid WARP_RESERVED length: got %d bytes, want 3", len(decoded))
	}
	copy(reserved[:], decoded)
	return reserved, nil
}
