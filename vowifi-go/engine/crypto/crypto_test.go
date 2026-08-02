package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"testing"
)

func TestPrfPlusHMACSHA256(t *testing.T) {
	prf, err := GetPRF(5)
	if err != nil {
		t.Fatalf("GetPRF: %v", err)
	}
	key := []byte("key")
	seed := []byte("seed")
	got, err := PrfPlus(prf, key, seed, 64)
	if err != nil {
		t.Fatalf("PrfPlus: %v", err)
	}
	t1 := hmacSHA256(key, append([]byte("seed"), 0x01))
	t2Input := append(append([]byte{}, t1...), []byte("seed")...)
	t2Input = append(t2Input, 0x02)
	t2 := hmacSHA256(key, t2Input)
	want := append(t1, t2...)
	if !bytes.Equal(got, want[:64]) {
		t.Fatalf("PrfPlus = % X, want % X", got, want[:64])
	}
}

func TestDiffieHellmanSharedSecretMatches(t *testing.T) {
	a, err := NewDiffieHellman(14)
	if err != nil {
		t.Fatalf("NewDiffieHellman(a): %v", err)
	}
	b, err := NewDiffieHellman(14)
	if err != nil {
		t.Fatalf("NewDiffieHellman(b): %v", err)
	}
	if err := a.GenerateKey(); err != nil {
		t.Fatalf("GenerateKey(a): %v", err)
	}
	if err := b.GenerateKey(); err != nil {
		t.Fatalf("GenerateKey(b): %v", err)
	}
	secretA, err := a.ComputeSharedSecret(b.PublicKeyBytes())
	if err != nil {
		t.Fatalf("ComputeSharedSecret(a): %v", err)
	}
	secretB, err := b.ComputeSharedSecret(a.PublicKeyBytes())
	if err != nil {
		t.Fatalf("ComputeSharedSecret(b): %v", err)
	}
	if !bytes.Equal(secretA, secretB) {
		t.Fatal("shared secrets differ")
	}
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// TestDiffieHellmanRejectsSmallSubgroupPeers: RFC 6989 §5 / binary 0x12dd500
// require peer ∈ [2, p-2]. The previous check admitted 1 (and p-1), the classic
// small-subgroup sentinels.
func TestDiffieHellmanRejectsSmallSubgroupPeers(t *testing.T) {
	a, err := NewDiffieHellman(14)
	if err != nil {
		t.Fatalf("NewDiffieHellman: %v", err)
	}
	if err := a.GenerateKey(); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := a.ComputeSharedSecret([]byte{1}); err == nil {
		t.Fatal("ComputeSharedSecret accepted peer = 1")
	}
	if _, err := a.ComputeSharedSecret([]byte{0}); err == nil {
		t.Fatal("ComputeSharedSecret accepted peer = 0")
	}
	// 2^2048 - 1 (all-0xFF) is >= p-1, so it must be rejected.
	if _, err := a.ComputeSharedSecret(bytes.Repeat([]byte{0xFF}, 256)); err == nil {
		t.Fatal("ComputeSharedSecret accepted peer >= p-1")
	}
	// A legitimate peer in [2, p-2] is accepted.
	b, _ := NewDiffieHellman(14)
	_ = b.GenerateKey()
	if _, err := a.ComputeSharedSecret(b.PublicKeyBytes()); err != nil {
		t.Fatalf("ComputeSharedSecret rejected valid peer: %v", err)
	}
}
