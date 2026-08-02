package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"strings"
)

var (
	ErrUnsupportedPRF     = errors.New("unsupported prf")
	ErrUnsupportedDHGroup = errors.New("unsupported diffie-hellman group")
)

type PRF interface {
	Compute(key, data []byte) []byte
	KeyLen() int
}

type hmacPRF struct {
	name    string
	keyLen  int
	newHash func() hash.Hash
}

func (p hmacPRF) Compute(key, data []byte) []byte {
	mac := hmac.New(p.newHash, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func (p hmacPRF) KeyLen() int {
	return p.keyLen
}

func GetPRF(id uint16) (PRF, error) {
	switch id {
	case 2:
		return hmacPRF{name: "sha1", keyLen: 20, newHash: sha1.New}, nil
	case 5:
		return hmacPRF{name: "sha256", keyLen: 32, newHash: sha256.New}, nil
	case 6:
		return hmacPRF{name: "sha384", keyLen: 48, newHash: sha512.New384}, nil
	case 7:
		return hmacPRF{name: "sha512", keyLen: 64, newHash: sha512.New}, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedPRF, id)
	}
}

func ParsePRF(name string) (uint16, error) {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.TrimPrefix(normalized, "prf")
	normalized = strings.TrimPrefix(normalized, "-")
	normalized = strings.TrimPrefix(normalized, "_")
	normalized = strings.ReplaceAll(normalized, "_", "")
	normalized = strings.ReplaceAll(normalized, "-", "")
	switch normalized {
	case "sha1":
		return 2, nil
	case "sha256":
		return 5, nil
	case "sha384":
		return 6, nil
	case "sha512":
		return 7, nil
	default:
		return 0, fmt.Errorf("%w %q", ErrUnsupportedPRF, name)
	}
}

func PrfPlus(prf PRF, key, seed []byte, n int) ([]byte, error) {
	if prf == nil {
		return nil, ErrUnsupportedPRF
	}
	if n < 0 {
		return nil, errors.New("negative prf+ length")
	}
	var out []byte
	var previous []byte
	for counter := byte(1); len(out) < n; counter++ {
		if counter == 0 {
			return nil, errors.New("prf+ counter overflow")
		}
		buf := make([]byte, 0, len(previous)+len(seed)+1)
		buf = append(buf, previous...)
		buf = append(buf, seed...)
		buf = append(buf, counter)
		previous = prf.Compute(key, buf)
		out = append(out, previous...)
	}
	return CloneBytes(out[:n]), nil
}

type DiffieHellman struct {
	Group     uint16
	p         *big.Int
	g         *big.Int
	private   *big.Int
	public    *big.Int
	SharedKey []byte
}

func NewDiffieHellman(group uint16) (*DiffieHellman, error) {
	p, g, err := groupParams(group)
	if err != nil {
		return nil, err
	}
	return &DiffieHellman{Group: group, p: p, g: g}, nil
}

func (d *DiffieHellman) GenerateKey() error {
	if d == nil || d.p == nil || d.g == nil {
		return ErrUnsupportedDHGroup
	}
	// RFC 6989 §5: private exponent x ∈ [2, p-2]. rand.Int returns [0, max),
	// so with max = p-3 we get [0, p-3) → +2 → [2, p-2]. NOTE: the binary's
	// DiffieHellman.GenerateKey (0x12dd380) draws x from [0, p) without this
	// clamp; the Go range is stricter (small-subgroup-safe) by design — a
	// deliberate safety deviation, not a byte-for-byte match.
	max := new(big.Int).Sub(d.p, big.NewInt(3))
	x, err := rand.Int(rand.Reader, max)
	if err != nil {
		return err
	}
	x.Add(x, big.NewInt(2))
	d.private = x
	d.public = new(big.Int).Exp(d.g, x, d.p)
	return nil
}

func (d *DiffieHellman) ComputeSharedSecret(peerPublic []byte) ([]byte, error) {
	if d == nil || d.p == nil || d.private == nil {
		return nil, errors.New("diffie-hellman private key unavailable")
	}
	peer := new(big.Int).SetBytes(peerPublic)
	// RFC 6989 §5 / binary 0x12dd500:200 — accept peer ∈ (1, p-1) = [2, p-2],
	// rejecting the small-subgroup sentinels 1 and p-1. The previous check
	// (peer ∈ [1, p-1]) was looser than the binary and admitted those values.
	two := big.NewInt(2)
	pMinus1 := new(big.Int).Sub(d.p, big.NewInt(1))
	if peer.Cmp(two) < 0 || peer.Cmp(pMinus1) >= 0 {
		return nil, errors.New("invalid diffie-hellman peer public key")
	}
	secret := new(big.Int).Exp(peer, d.private, d.p)
	d.SharedKey = fixedWidth(secret, dhByteLen(d.p))
	return CloneBytes(d.SharedKey), nil
}

func (d *DiffieHellman) PublicKeyBytes() []byte {
	if d == nil || d.public == nil {
		return nil
	}
	return fixedWidth(d.public, dhByteLen(d.p))
}

func RandomBytes(n int) ([]byte, error) {
	if n < 0 {
		return nil, errors.New("negative random byte count")
	}
	out := make([]byte, n)
	_, err := io.ReadFull(rand.Reader, out)
	return out, err
}

func CloneBytes(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}

func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func groupParams(group uint16) (*big.Int, *big.Int, error) {
	switch group {
	case 2:
		return mustPrime(modp1024Hex), big.NewInt(2), nil
	case 14:
		return mustPrime(modp2048Hex), big.NewInt(2), nil
	default:
		return nil, nil, fmt.Errorf("%w: %d", ErrUnsupportedDHGroup, group)
	}
}

func mustPrime(s string) *big.Int {
	n, ok := new(big.Int).SetString(strings.ReplaceAll(s, "\n", ""), 16)
	if !ok {
		panic("invalid MODP prime")
	}
	return n
}

func fixedWidth(n *big.Int, width int) []byte {
	raw := n.Bytes()
	if len(raw) >= width {
		return CloneBytes(raw[len(raw)-width:])
	}
	out := make([]byte, width)
	copy(out[width-len(raw):], raw)
	return out
}

func dhByteLen(p *big.Int) int {
	return (p.BitLen() + 7) / 8
}

func DecodeHex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

const modp1024Hex = `
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1
29024E088A67CC74020BBEA63B139B22514A08798E3404DD
EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245
E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381
FFFFFFFFFFFFFFFF`

const modp2048Hex = `
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1
29024E088A67CC74020BBEA63B139B22514A08798E3404DD
EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245
E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D
C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F
83655D23DCA3AD961C62F356208552BB9ED529077096966D
670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B
E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9
DE2BCBF6955817183995497CEA956AE515D2261898FA0510
15728E5A8AACAA68FFFFFFFFFFFFFFFF`
