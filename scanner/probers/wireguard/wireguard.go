package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"core-warp-scanner/scanner"
)

// Prober implements scanner.Prober by sending a WireGuard handshake initiation
// over UDP and measuring the time until a valid handshake response or cookie
// reply is received.
type Prober struct {
	creds   Credentials
	timeout time.Duration
}

var _ scanner.Prober = (*Prober)(nil)

// New returns a stateless, goroutine-safe WireGuard UDP Prober configured with
// creds and a per-probe timeout.
func New(creds Credentials, timeout time.Duration) (*Prober, error) {
	if timeout <= 0 {
		return nil, fmt.Errorf("wireguard: timeout must be positive, got %v", timeout)
	}
	var zeroKey [32]byte
	if creds.ClientPrivateKey == zeroKey {
		return nil, errors.New("wireguard: client private key must be non-zero")
	}
	if creds.PeerPublicKey == zeroKey {
		return nil, errors.New("wireguard: peer public key must be non-zero")
	}
	return &Prober{
		creds:   creds,
		timeout: timeout,
	}, nil
}

// Probe sends a single WireGuard handshake initiation packet to target and
// returns the round-trip time (RTT) upon receiving a matching handshake response
// or cookie reply.
func (p *Prober) Probe(ctx context.Context, target netip.AddrPort) (time.Duration, error) {
	if ctx == nil {
		return 0, errors.New("wireguard probe: nil context")
	}
	if !target.IsValid() {
		return 0, fmt.Errorf("wireguard probe: invalid target %v", target)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	packet, senderIndex, err := buildHandshakeInitiation(p.creds)
	if err != nil {
		return 0, fmt.Errorf("wireguard probe: build handshake: %w", err)
	}

	udpAddr := net.UDPAddrFromAddrPort(target)
	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		return 0, fmt.Errorf("wireguard probe: dial udp %s: %w", target, err)
	}
	defer conn.Close()

	deadline := time.Now().Add(p.timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, fmt.Errorf("wireguard probe: set deadline: %w", err)
	}

	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stop()

	start := time.Now()
	if _, err := conn.Write(packet[:]); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, ctxErr
		}
		return 0, fmt.Errorf("wireguard probe: write: %w", err)
	}

	var buf [2048]byte
	for {
		n, err := conn.Read(buf[:])
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return 0, ctxErr
			}
			return 0, fmt.Errorf("wireguard probe: read: %w", err)
		}
		if isValidHandshakeReply(buf[:n], senderIndex) {
			return time.Since(start), nil
		}
	}
}
