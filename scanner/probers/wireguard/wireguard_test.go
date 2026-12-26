package wireguard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

func generateTestKeypair(t *testing.T) (priv [32]byte, pub [32]byte) {
	t.Helper()
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	clampPrivateKey(&priv)
	derived, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatalf("curve25519.X25519 failed: %v", err)
	}
	copy(pub[:], derived)
	return priv, pub
}

func TestParseCredentials(t *testing.T) {
	priv, _ := generateTestKeypair(t)
	validPrivB64 := base64.StdEncoding.EncodeToString(priv[:])
	shortKeyB64 := base64.StdEncoding.EncodeToString(make([]byte, 16))
	longKeyB64 := base64.StdEncoding.EncodeToString(make([]byte, 33))
	zeroKeyB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	reserved := [3]byte{0x12, 0x34, 0x56}

	tests := []struct {
		name      string
		clientB64 string
		peerB64   string
		reserved  [3]byte
		wantErr   bool
	}{
		{
			name:      "valid keys with default WARP peer key and reserved bytes",
			clientB64: validPrivB64,
			peerB64:   DefaultWARPPublicKey,
			reserved:  reserved,
			wantErr:   false,
		},
		{
			name:      "invalid client base64",
			clientB64: "not-valid-base64!!!",
			peerB64:   DefaultWARPPublicKey,
			wantErr:   true,
		},
		{
			name:      "invalid peer base64",
			clientB64: validPrivB64,
			peerB64:   "***",
			wantErr:   true,
		},
		{
			name:      "newline in base64 rejected",
			clientB64: validPrivB64 + "\n",
			peerB64:   DefaultWARPPublicKey,
			wantErr:   true,
		},
		{
			name:      "client key wrong length (too short)",
			clientB64: shortKeyB64,
			peerB64:   DefaultWARPPublicKey,
			wantErr:   true,
		},
		{
			name:      "peer key wrong length (too long)",
			clientB64: validPrivB64,
			peerB64:   longKeyB64,
			wantErr:   true,
		},
		{
			name:      "empty client key",
			clientB64: "",
			peerB64:   DefaultWARPPublicKey,
			wantErr:   true,
		},
		{
			name:      "all-zero client key rejected",
			clientB64: zeroKeyB64,
			peerB64:   DefaultWARPPublicKey,
			wantErr:   true,
		},
		{
			name:      "all-zero peer key rejected",
			clientB64: validPrivB64,
			peerB64:   zeroKeyB64,
			wantErr:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			creds, err := ParseCredentials(tc.clientB64, tc.peerB64, tc.reserved)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if creds.ClientPrivateKey != priv {
				t.Errorf("ClientPrivateKey mismatch")
			}
			if creds.Reserved != tc.reserved {
				t.Errorf("Reserved = %v, want %v", creds.Reserved, tc.reserved)
			}
			if creds.PeerPublicKey == ([32]byte{}) {
				t.Errorf("PeerPublicKey should not be zero")
			}
		})
	}
}

func TestBuildHandshakeInitiation(t *testing.T) {
	clientPriv, clientPub := generateTestKeypair(t)
	peerPriv, peerPub := generateTestKeypair(t)
	reserved := [3]byte{0xaa, 0xbb, 0xcc}

	creds := Credentials{
		ClientPrivateKey: clientPriv,
		PeerPublicKey:    peerPub,
		Reserved:         reserved,
	}

	pkt1, idx1, err := buildHandshakeInitiation(creds)
	if err != nil {
		t.Fatalf("buildHandshakeInitiation failed: %v", err)
	}

	if len(pkt1) != 148 {
		t.Fatalf("packet length = %d, want 148", len(pkt1))
	}
	if pkt1[0] != 0x01 {
		t.Errorf("type byte = %#x, want 0x01", pkt1[0])
	}
	if !bytes.Equal(pkt1[1:4], reserved[:]) {
		t.Errorf("reserved bytes = %x, want %x", pkt1[1:4], reserved)
	}
	if gotIdx := binary.LittleEndian.Uint32(pkt1[4:8]); gotIdx != idx1 {
		t.Errorf("sender index bytes = %d, want %d", gotIdx, idx1)
	}

	var zero16 [16]byte
	var zero28 [28]byte
	var zero32 [32]byte
	var zero48 [48]byte
	if bytes.Equal(pkt1[8:40], zero32[:]) {
		t.Error("ephemeral public key should be non-zero")
	}
	if bytes.Equal(pkt1[40:88], zero48[:]) {
		t.Error("encrypted static key should be non-zero")
	}
	if bytes.Equal(pkt1[88:116], zero28[:]) {
		t.Error("encrypted timestamp should be non-zero")
	}
	if bytes.Equal(pkt1[116:132], zero16[:]) {
		t.Error("MAC1 should be non-zero")
	}
	if !bytes.Equal(pkt1[132:148], zero16[:]) {
		t.Errorf("MAC2 = %x, want all zeros", pkt1[132:148])
	}

	// Verify MAC1 and full Noise_IKpsk2 responder-side decryption.
	verifyResponderDecryption(t, pkt1, peerPriv, peerPub, clientPub)

	// Verify consecutive calls produce fresh ephemeral keys, sender indices, and ciphertexts.
	pkt2, idx2, err := buildHandshakeInitiation(creds)
	if err != nil {
		t.Fatalf("second buildHandshakeInitiation failed: %v", err)
	}
	if idx1 == idx2 {
		t.Errorf("expected distinct sender indices across calls, both were %d", idx1)
	}
	if bytes.Equal(pkt1[8:40], pkt2[8:40]) {
		t.Error("expected distinct ephemeral public keys across calls")
	}
	if bytes.Equal(pkt1[40:88], pkt2[40:88]) {
		t.Error("expected distinct encrypted static payloads across calls")
	}
	if bytes.Equal(pkt1[88:116], pkt2[88:116]) {
		t.Error("expected distinct encrypted timestamp payloads across calls")
	}
	if bytes.Equal(pkt1[116:132], pkt2[116:132]) {
		t.Error("expected distinct MAC1 values across calls")
	}
}

func verifyResponderDecryption(t *testing.T, pkt [148]byte, peerPriv, peerPub, wantClientPub [32]byte) {
	t.Helper()

	mac1KeyHasher := newBlake2s256()
	mac1KeyHasher.Write([]byte(labelMAC1))
	mac1KeyHasher.Write(peerPub[:])
	var mac1Key [32]byte
	copy(mac1Key[:], mac1KeyHasher.Sum(nil))

	mac1Hasher, err := blake2s.New128(mac1Key[:])
	if err != nil {
		t.Fatalf("blake2s.New128 failed: %v", err)
	}
	mac1Hasher.Write(pkt[:116])
	wantMAC1 := mac1Hasher.Sum(nil)
	if !bytes.Equal(pkt[116:132], wantMAC1) {
		t.Fatalf("MAC1 mismatch: got %x, want %x", pkt[116:132], wantMAC1)
	}

	chainKey := initialChainKey
	hashState := mixHash(initialHash, peerPub[:])
	hashState = mixHash(hashState, pkt[8:40])
	chainKey = kdf1(chainKey, pkt[8:40])

	sharedES, err := curve25519.X25519(peerPriv[:], pkt[8:40])
	if err != nil {
		t.Fatalf("responder DH(peerPriv, ePub) failed: %v", err)
	}
	var aeadKey [32]byte
	chainKey, aeadKey = kdf2(chainKey, sharedES)

	aead1, err := chacha20poly1305.New(aeadKey[:])
	if err != nil {
		t.Fatalf("chacha20poly1305.New failed: %v", err)
	}
	gotClientPub, err := aead1.Open(nil, zeroNonce[:], pkt[40:88], hashState[:])
	if err != nil {
		t.Fatalf("failed to decrypt static public key: %v", err)
	}
	if !bytes.Equal(gotClientPub, wantClientPub[:]) {
		t.Fatalf("decrypted client static key = %x, want %x", gotClientPub, wantClientPub)
	}
	hashState = mixHash(hashState, pkt[40:88])

	sharedSS, err := curve25519.X25519(peerPriv[:], gotClientPub)
	if err != nil {
		t.Fatalf("responder DH(peerPriv, clientPub) failed: %v", err)
	}
	_, aeadKey = kdf2(chainKey, sharedSS)

	aead2, err := chacha20poly1305.New(aeadKey[:])
	if err != nil {
		t.Fatalf("chacha20poly1305.New failed: %v", err)
	}
	ts, err := aead2.Open(nil, zeroNonce[:], pkt[88:116], hashState[:])
	if err != nil {
		t.Fatalf("failed to decrypt timestamp: %v", err)
	}
	if len(ts) != 12 {
		t.Fatalf("decrypted timestamp length = %d, want 12", len(ts))
	}
}

func TestNew_Validation(t *testing.T) {
	priv, _ := generateTestKeypair(t)
	validCreds, err := ParseCredentials(
		base64.StdEncoding.EncodeToString(priv[:]),
		DefaultWARPPublicKey,
		[3]byte{},
	)
	if err != nil {
		t.Fatalf("ParseCredentials failed: %v", err)
	}

	if _, err := New(validCreds, 0); err == nil {
		t.Error("expected error for zero timeout")
	}
	if _, err := New(validCreds, -time.Millisecond); err == nil {
		t.Error("expected error for negative timeout")
	}

	noClientPriv := validCreds
	noClientPriv.ClientPrivateKey = [32]byte{}
	if _, err := New(noClientPriv, time.Second); err == nil {
		t.Error("expected error for all-zero client private key")
	}

	noPeerPub := validCreds
	noPeerPub.PeerPublicKey = [32]byte{}
	if _, err := New(noPeerPub, time.Second); err == nil {
		t.Error("expected error for all-zero peer public key")
	}
}

func startLocalUDPResponder(t *testing.T, handler func(pc net.PacketConn, addr net.Addr, req []byte)) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		var buf [2048]byte
		for {
			n, addr, err := pc.ReadFrom(buf[:])
			if err != nil {
				return
			}
			if handler != nil {
				req := make([]byte, n)
				copy(req, buf[:n])
				handler(pc, addr, req)
			}
		}
	}()

	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})

	addrPort, err := netip.ParseAddrPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("ParseAddrPort(%q) failed: %v", pc.LocalAddr().String(), err)
	}
	return addrPort
}

func newTestProber(t *testing.T, timeout time.Duration) *Prober {
	t.Helper()
	priv, _ := generateTestKeypair(t)
	creds, err := ParseCredentials(
		base64.StdEncoding.EncodeToString(priv[:]),
		DefaultWARPPublicKey,
		[3]byte{1, 2, 3},
	)
	if err != nil {
		t.Fatalf("ParseCredentials failed: %v", err)
	}
	p, err := New(creds, timeout)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	return p
}

func TestProber_Probe(t *testing.T) {
	t.Run("valid Type 2 handshake response succeeds", func(t *testing.T) {
		target := startLocalUDPResponder(t, func(pc net.PacketConn, addr net.Addr, req []byte) {
			if len(req) != 148 || req[0] != 0x01 {
				return
			}
			time.Sleep(20 * time.Millisecond)
			var resp [92]byte
			resp[0] = 0x02
			copy(resp[8:12], req[4:8]) // Echo senderIndex as receiverIndex
			_, _ = pc.WriteTo(resp[:], addr)
		})

		p := newTestProber(t, 500*time.Millisecond)
		rtt, err := p.Probe(context.Background(), target)
		if err != nil {
			t.Fatalf("Probe failed: %v", err)
		}
		if rtt <= 0 {
			t.Errorf("expected rtt > 0, got %v", rtt)
		}
	})

	t.Run("valid Type 3 cookie reply succeeds", func(t *testing.T) {
		target := startLocalUDPResponder(t, func(pc net.PacketConn, addr net.Addr, req []byte) {
			if len(req) != 148 || req[0] != 0x01 {
				return
			}
			time.Sleep(20 * time.Millisecond)
			var resp [64]byte
			resp[0] = 0x03
			copy(resp[4:8], req[4:8]) // Echo senderIndex as receiverIndex
			_, _ = pc.WriteTo(resp[:], addr)
		})

		p := newTestProber(t, 500*time.Millisecond)
		rtt, err := p.Probe(context.Background(), target)
		if err != nil {
			t.Fatalf("Probe failed: %v", err)
		}
		if rtt <= 0 {
			t.Errorf("expected rtt > 0, got %v", rtt)
		}
	})

	t.Run("garbage packet rejected and times out", func(t *testing.T) {
		target := startLocalUDPResponder(t, func(pc net.PacketConn, addr net.Addr, req []byte) {
			_, _ = pc.WriteTo([]byte("garbage-udp-payload"), addr)
		})

		p := newTestProber(t, 60*time.Millisecond)
		rtt, err := p.Probe(context.Background(), target)
		if err == nil {
			t.Fatalf("expected timeout error, got rtt=%v", rtt)
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("expected os.ErrDeadlineExceeded, got %v", err)
		}
	})

	t.Run("wrong receiverIndex rejected and times out", func(t *testing.T) {
		target := startLocalUDPResponder(t, func(pc net.PacketConn, addr net.Addr, req []byte) {
			var resp [92]byte
			resp[0] = 0x02
			senderIdx := binary.LittleEndian.Uint32(req[4:8])
			binary.LittleEndian.PutUint32(resp[8:12], senderIdx+1)
			_, _ = pc.WriteTo(resp[:], addr)
		})

		p := newTestProber(t, 60*time.Millisecond)
		rtt, err := p.Probe(context.Background(), target)
		if err == nil {
			t.Fatalf("expected timeout error, got rtt=%v", rtt)
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("expected os.ErrDeadlineExceeded, got %v", err)
		}
	})

	t.Run("garbage packet ignored when followed by valid reply", func(t *testing.T) {
		target := startLocalUDPResponder(t, func(pc net.PacketConn, addr net.Addr, req []byte) {
			time.Sleep(20 * time.Millisecond)
			_, _ = pc.WriteTo([]byte("not-wireguard"), addr)
			var resp [92]byte
			resp[0] = 0x02
			copy(resp[8:12], req[4:8])
			_, _ = pc.WriteTo(resp[:], addr)
		})

		p := newTestProber(t, 500*time.Millisecond)
		rtt, err := p.Probe(context.Background(), target)
		if err != nil {
			t.Fatalf("Probe failed: %v", err)
		}
		if rtt <= 0 {
			t.Errorf("expected rtt > 0, got %v", rtt)
		}
	})

	t.Run("silent server times out", func(t *testing.T) {
		target := startLocalUDPResponder(t, nil)

		p := newTestProber(t, 60*time.Millisecond)
		rtt, err := p.Probe(context.Background(), target)
		if err == nil {
			t.Fatalf("expected timeout error, got rtt=%v", rtt)
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("expected os.ErrDeadlineExceeded, got %v", err)
		}
	})

	t.Run("pre-canceled context returns context.Canceled", func(t *testing.T) {
		target := startLocalUDPResponder(t, nil)
		p := newTestProber(t, 2*time.Second)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		start := time.Now()
		_, err := p.Probe(ctx, target)
		elapsed := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if elapsed > 200*time.Millisecond {
			t.Errorf("pre-canceled context took too long: %v", elapsed)
		}
	})

	t.Run("mid-flight canceled context unblocks promptly", func(t *testing.T) {
		received := make(chan struct{}, 1)
		target := startLocalUDPResponder(t, func(pc net.PacketConn, addr net.Addr, req []byte) {
			select {
			case received <- struct{}{}:
			default:
			}
		})
		p := newTestProber(t, 3*time.Second)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		go func() {
			select {
			case <-received:
				time.Sleep(15 * time.Millisecond)
				cancel()
			case <-time.After(time.Second):
				cancel()
			}
		}()

		start := time.Now()
		_, err := p.Probe(ctx, target)
		elapsed := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if elapsed > 500*time.Millisecond {
			t.Errorf("mid-flight cancellation took too long: %v", elapsed)
		}
	})

	t.Run("invalid AddrPort returns error without dialing", func(t *testing.T) {
		p := newTestProber(t, time.Second)
		if _, err := p.Probe(context.Background(), netip.AddrPort{}); err == nil {
			t.Fatal("expected error for invalid netip.AddrPort")
		}
	})

	t.Run("concurrent probes share Prober safely", func(t *testing.T) {
		var handlerWG sync.WaitGroup
		target := startLocalUDPResponder(t, func(pc net.PacketConn, addr net.Addr, req []byte) {
			if len(req) != 148 || req[0] != 0x01 {
				return
			}
			handlerWG.Add(1)
			go func() {
				defer handlerWG.Done()
				time.Sleep(20 * time.Millisecond)
				var resp [92]byte
				resp[0] = 0x02
				copy(resp[8:12], req[4:8])
				_, _ = pc.WriteTo(resp[:], addr)
			}()
		})
		t.Cleanup(handlerWG.Wait)

		p := newTestProber(t, time.Second)
		const workers = 16
		errs := make(chan error, workers)
		var wg sync.WaitGroup
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				rtt, err := p.Probe(context.Background(), target)
				if err != nil {
					errs <- err
					return
				}
				if rtt <= 0 {
					errs <- errors.New("expected rtt > 0")
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Errorf("concurrent probe failed: %v", err)
		}
	})
}
