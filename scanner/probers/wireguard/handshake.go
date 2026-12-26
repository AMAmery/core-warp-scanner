package wireguard

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// DefaultWARPPublicKey is Cloudflare WARP's static WireGuard peer public key.
const DefaultWARPPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

const (
	noiseConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	noiseIdentifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	labelMAC1         = "mac1----"

	msgTypeInitiation  byte = 0x01
	msgTypeResponse    byte = 0x02
	msgTypeCookieReply byte = 0x03

	handshakeInitiationLen = 148
	handshakeResponseLen   = 92
	cookieReplyLen         = 64

	tai64nBase = uint64(4611686018427387914) // 2^62 + 10 (TAI64 epoch offset)
)

var (
	initialChainKey [32]byte
	initialHash     [32]byte
	zeroNonce       [chacha20poly1305.NonceSize]byte

	timestampMu   sync.Mutex
	lastTimestamp struct {
		sec  uint64
		nsec uint32
	}
)

func init() {
	initialChainKey = blake2s.Sum256([]byte(noiseConstruction))
	initialHash = mixHash(initialChainKey, []byte(noiseIdentifier))
}

// Credentials holds the WireGuard keys and optional Cloudflare WARP reserved
// bytes used to construct handshake initiation packets.
type Credentials struct {
	ClientPrivateKey [32]byte
	PeerPublicKey    [32]byte
	Reserved         [3]byte // Optional 3-byte Cloudflare WARP client ID; zero for standard WireGuard
}

// ParseCredentials decodes and strictly validates base64-encoded WireGuard keys
// (32 bytes each, non-zero) alongside optional 3-byte reserved client ID bytes.
func ParseCredentials(clientPrivateKeyBase64, peerPublicKeyBase64 string, reserved [3]byte) (Credentials, error) {
	clientPriv, err := decodeKeyBase64("client private key", clientPrivateKeyBase64)
	if err != nil {
		return Credentials{}, err
	}
	peerPub, err := decodeKeyBase64("peer public key", peerPublicKeyBase64)
	if err != nil {
		return Credentials{}, err
	}
	return Credentials{
		ClientPrivateKey: clientPriv,
		PeerPublicKey:    peerPub,
		Reserved:         reserved,
	}, nil
}

func decodeKeyBase64(name, encoded string) ([32]byte, error) {
	var key [32]byte
	if strings.ContainsAny(encoded, "\r\n") {
		return key, fmt.Errorf("wireguard: invalid %s: unexpected newline", name)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return key, fmt.Errorf("wireguard: invalid %s base64: %w", name, err)
	}
	if len(decoded) != 32 {
		return key, fmt.Errorf("wireguard: invalid %s length: got %d bytes, want 32", name, len(decoded))
	}
	copy(key[:], decoded)
	if key == ([32]byte{}) {
		return key, fmt.Errorf("wireguard: invalid %s: all-zero key", name)
	}
	return key, nil
}

// buildHandshakeInitiation constructs a 148-byte WireGuard Handshake Initiation
// packet according to the Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s specification.
func buildHandshakeInitiation(creds Credentials) (packet [handshakeInitiationLen]byte, senderIndex uint32, err error) {
	var zeroKey [32]byte
	if creds.ClientPrivateKey == zeroKey {
		return packet, 0, fmt.Errorf("wireguard: client private key must be non-zero")
	}
	if creds.PeerPublicKey == zeroKey {
		return packet, 0, fmt.Errorf("wireguard: peer public key must be non-zero")
	}

	packet[0] = msgTypeInitiation
	copy(packet[1:4], creds.Reserved[:])

	if _, err := io.ReadFull(rand.Reader, packet[4:8]); err != nil {
		return packet, 0, fmt.Errorf("wireguard: generate sender index: %w", err)
	}
	senderIndex = binary.LittleEndian.Uint32(packet[4:8])

	var ephemeralPrivate [32]byte
	defer clear(ephemeralPrivate[:])
	if _, err := io.ReadFull(rand.Reader, ephemeralPrivate[:]); err != nil {
		return packet, 0, fmt.Errorf("wireguard: generate ephemeral key: %w", err)
	}
	clampPrivateKey(&ephemeralPrivate)

	ephemeralPublic, err := curve25519.X25519(ephemeralPrivate[:], curve25519.Basepoint)
	if err != nil {
		return packet, 0, fmt.Errorf("wireguard: derive ephemeral public key: %w", err)
	}
	copy(packet[8:40], ephemeralPublic)

	chainKey := initialChainKey
	hashState := mixHash(initialHash, creds.PeerPublicKey[:])
	hashState = mixHash(hashState, packet[8:40])
	chainKey = kdf1(chainKey, packet[8:40])

	sharedES, err := curve25519.X25519(ephemeralPrivate[:], creds.PeerPublicKey[:])
	if err != nil {
		return packet, 0, fmt.Errorf("wireguard: ephemeral DH: %w", err)
	}
	defer clear(sharedES)

	var aeadKey [32]byte
	defer clear(aeadKey[:])
	chainKey, aeadKey = kdf2(chainKey, sharedES)

	staticPublic, err := curve25519.X25519(creds.ClientPrivateKey[:], curve25519.Basepoint)
	if err != nil {
		return packet, 0, fmt.Errorf("wireguard: derive static public key: %w", err)
	}
	if err := sealAEAD(packet[40:40], aeadKey, staticPublic, hashState[:]); err != nil {
		return packet, 0, err
	}
	hashState = mixHash(hashState, packet[40:88])

	sharedSS, err := curve25519.X25519(creds.ClientPrivateKey[:], creds.PeerPublicKey[:])
	if err != nil {
		return packet, 0, fmt.Errorf("wireguard: static DH: %w", err)
	}
	defer clear(sharedSS)

	_, aeadKey = kdf2(chainKey, sharedSS)
	timestamp := tai64nNow()
	if err := sealAEAD(packet[88:88], aeadKey, timestamp[:], hashState[:]); err != nil {
		return packet, 0, err
	}

	// Compute MAC1 over packet[0:116] using key BLAKE2s-256(LabelMAC1 || PeerPublicKey).
	mac1KeyHasher := newBlake2s256()
	mac1KeyHasher.Write([]byte(labelMAC1))
	mac1KeyHasher.Write(creds.PeerPublicKey[:])
	var mac1Key [32]byte
	copy(mac1Key[:], mac1KeyHasher.Sum(nil))

	mac1Hasher, err := blake2s.New128(mac1Key[:])
	if err != nil {
		return packet, 0, fmt.Errorf("wireguard: init mac1 blake2s: %w", err)
	}
	mac1Hasher.Write(packet[:116])
	mac1Hasher.Sum(packet[116:116])
	// packet[132:148] (MAC2) remains zero-filled.

	return packet, senderIndex, nil
}

// isValidHandshakeReply reports whether buf is a valid WireGuard Handshake Response
// (type 0x02) or Cookie Reply (type 0x03) addressed to expectedReceiverIndex.
func isValidHandshakeReply(buf []byte, expectedReceiverIndex uint32) bool {
	switch {
	case len(buf) == handshakeResponseLen && buf[0] == msgTypeResponse:
		return binary.LittleEndian.Uint32(buf[8:12]) == expectedReceiverIndex
	case len(buf) == cookieReplyLen && buf[0] == msgTypeCookieReply:
		return binary.LittleEndian.Uint32(buf[4:8]) == expectedReceiverIndex
	default:
		return false
	}
}

func clampPrivateKey(key *[32]byte) {
	key[0] &= 248
	key[31] = (key[31] & 127) | 64
}

func newBlake2s256() hash.Hash {
	h, err := blake2s.New256(nil)
	if err != nil {
		panic(err)
	}
	return h
}

func mixHash(h [32]byte, data []byte) [32]byte {
	hasher := newBlake2s256()
	hasher.Write(h[:])
	hasher.Write(data)
	var out [32]byte
	copy(out[:], hasher.Sum(nil))
	return out
}

func hmacBlake2s(key []byte, chunks ...[]byte) [32]byte {
	mac := hmac.New(newBlake2s256, key)
	for _, chunk := range chunks {
		mac.Write(chunk)
	}
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func kdf1(key [32]byte, input []byte) [32]byte {
	prk := hmacBlake2s(key[:], input)
	defer clear(prk[:])
	return hmacBlake2s(prk[:], []byte{0x01})
}

func kdf2(key [32]byte, input []byte) (t1, t2 [32]byte) {
	prk := hmacBlake2s(key[:], input)
	defer clear(prk[:])
	t1 = hmacBlake2s(prk[:], []byte{0x01})
	t2 = hmacBlake2s(prk[:], t1[:], []byte{0x02})
	return t1, t2
}

func sealAEAD(dst []byte, key [32]byte, plaintext, additionalData []byte) error {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return fmt.Errorf("wireguard: init chacha20poly1305: %w", err)
	}
	aead.Seal(dst, zeroNonce[:], plaintext, additionalData)
	return nil
}

func tai64nNow() [12]byte {
	now := time.Now()
	sec := tai64nBase + uint64(now.Unix())
	nsec := uint32(now.Nanosecond())

	timestampMu.Lock()
	if sec < lastTimestamp.sec || (sec == lastTimestamp.sec && nsec <= lastTimestamp.nsec) {
		sec = lastTimestamp.sec
		nsec = lastTimestamp.nsec + 1
		if nsec >= 1_000_000_000 {
			sec++
			nsec = 0
		}
	}
	lastTimestamp.sec = sec
	lastTimestamp.nsec = nsec
	timestampMu.Unlock()

	var ts [12]byte
	binary.BigEndian.PutUint64(ts[0:8], sec)
	binary.BigEndian.PutUint32(ts[8:12], nsec)
	return ts
}
