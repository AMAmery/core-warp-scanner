package fixed

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"core-warp-scanner/scanner"
)

// Measurer implements scanner.Measurer by executing a fixed number of
// sequential probes against a target and aggregating latency and packet loss
// metrics from successful responses.
type Measurer struct {
	prober   scanner.Prober
	attempts int
	interval time.Duration
}

var _ scanner.Measurer = (*Measurer)(nil)

// New returns a synchronous, goroutine-safe fixed-attempts Measurer.
// An interval of 0 disables waiting between probe attempts.
func New(prober scanner.Prober, attempts int, interval time.Duration) (*Measurer, error) {
	if prober == nil {
		return nil, errors.New("fixed measurer: prober must not be nil")
	}
	if attempts <= 0 {
		return nil, fmt.Errorf("fixed measurer: attempts must be positive, got %d", attempts)
	}
	if interval < 0 {
		return nil, fmt.Errorf("fixed measurer: interval must be non-negative, got %v", interval)
	}
	return &Measurer{
		prober:   prober,
		attempts: attempts,
		interval: interval,
	}, nil
}

// Measure evaluates target by running up to m.attempts sequential probes and
// aggregating latency, jitter, and packet loss into a scanner.Result.
func (m *Measurer) Measure(ctx context.Context, target netip.AddrPort) scanner.Result {
	if !target.IsValid() {
		return scanner.Result{
			Target:     target,
			PacketLoss: 100.0,
			Err:        fmt.Errorf("invalid target address"),
		}
	}
	if ctx == nil {
		return scanner.Result{
			Target:     target,
			PacketLoss: 100.0,
			Err:        errors.New("fixed measurer: nil context"),
		}
	}
	if err := ctx.Err(); err != nil {
		return scanner.Result{
			Target:     target,
			PacketLoss: 100.0,
			Err:        err,
		}
	}

	rtts := make([]time.Duration, 0, min(m.attempts, 16))
	var lastErr error

	for i := range m.attempts {
		if i > 0 && m.interval > 0 {
			if err := waitInterval(ctx, m.interval); err != nil {
				return scanner.Result{
					Target:     target,
					PacketLoss: 100.0,
					Err:        err,
				}
			}
		}

		rtt, err := m.prober.Probe(ctx, target)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return scanner.Result{
				Target:     target,
				PacketLoss: 100.0,
				Err:        ctxErr,
			}
		}
		if err != nil {
			lastErr = err
			continue
		}
		rtts = append(rtts, rtt)
	}

	if len(rtts) == 0 {
		return scanner.Result{
			Target:     target,
			PacketLoss: 100.0,
			Err:        lastErr,
		}
	}

	return aggregateResult(target, m.attempts, rtts)
}

func waitInterval(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

func aggregateResult(target netip.AddrPort, attempts int, rtts []time.Duration) scanner.Result {
	successes := len(rtts)
	minRTT := rtts[0]
	var sum time.Duration
	var jitterSum time.Duration

	for i, rtt := range rtts {
		sum += rtt
		if rtt < minRTT {
			minRTT = rtt
		}
		if i > 0 {
			diff := rtt - rtts[i-1]
			if diff < 0 {
				diff = -diff
			}
			jitterSum += diff
		}
	}

	var jitter time.Duration
	if successes >= 2 {
		jitter = jitterSum / time.Duration(successes-1)
	}

	packetLoss := float64(attempts-successes) / float64(attempts) * 100.0
	
	avgLatency := sum / time.Duration(successes)

	return scanner.Result{
		Target:     target,
		AvgLatency: avgLatency,
		MinLatency: minRTT,
		Jitter:     jitter,
		PacketLoss: packetLoss,
	}
}
