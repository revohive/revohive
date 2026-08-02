package crypto

import (
	"bytes"
	"testing"
)

func TestPrfPlusRFC7296Section214KAT(t *testing.T) {
	// Expected bytes were generated independently with OpenSSL HMAC-SHA256.
	prf, err := GetPRF(5)
	if err != nil {
		t.Fatalf("GetPRF: %v", err)
	}
	key := DecodeHex("75f3ac8b5afcce9871da3a5d84d0248ecbbd22bf70390b3c000dbda8738199d7")
	seed := DecodeHex(
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
			"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" +
			"01020304050607081112131415161718",
	)
	want := DecodeHex(
		"38a9688e4fa53379d9708f124497c0fb8e947eb0507b018ec706d534f9e346e1" +
			"4c2b11c55a8637526b8053a76f1081b22c8434e0ace51bfc66d98de42b630098" +
			"b06ac9e8ef0c81d7607c2fb75a3008a7c80042a1f717dedc1fc72378790fecb4" +
			"69b84422e54e263747246ef8cf52063ad9233c350664eac97539146dec5b6aa5" +
			"e52b4f4eecc35dbfc871862186b9ef1d7a16233d20d3120d9acaa80c33ff0447" +
			"a3527d7ec36d4253a78f38362fe7a2aa7eeb7c6d801c6a316d6db4ecc73b87b0",
	)
	got, err := PrfPlus(prf, key, seed, len(want))
	if err != nil {
		t.Fatalf("PrfPlus: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("PrfPlus = %x, want %x", got, want)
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
