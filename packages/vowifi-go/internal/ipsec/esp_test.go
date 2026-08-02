package ipsec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"testing"
)

func TestEncapsulateDecapsulateCBC(t *testing.T) {
	sa := NewSecurityAssociationCBC(
		0x11223344,
		"aes-cbc",
		bytes.Repeat([]byte{0x11}, 32),
		"hmac-sha256-128",
		bytes.Repeat([]byte{0x22}, 32),
	)
	packet, err := EncapsulateWithNextHeader(sa, []byte("hello over esp"), NextHeaderIPv6)
	if err != nil {
		t.Fatalf("EncapsulateWithNextHeader: %v", err)
	}
	plain, next, err := DecapsulateWithNextHeader(sa, packet)
	if err != nil {
		t.Fatalf("DecapsulateWithNextHeader: %v", err)
	}
	if next != NextHeaderIPv6 || string(plain) != "hello over esp" {
		t.Fatalf("plain=%q next=%d", plain, next)
	}
	packet[len(packet)-1] ^= 1
	if _, _, err := DecapsulateWithNextHeader(sa, packet); err == nil {
		t.Fatal("DecapsulateWithNextHeader succeeded after ICV corruption")
	}
}

func TestEncapsulateDecapsulateAEADGCM(t *testing.T) {
	sa := NewSecurityAssociation(
		0x55667788,
		"aes-gcm-16",
		bytes.Repeat([]byte{0x33}, 20),
		"none",
		nil,
	)
	packet, err := EncapsulateWithNextHeader(sa, []byte("hello over esp gcm"), NextHeaderIPv6)
	if err != nil {
		t.Fatalf("EncapsulateWithNextHeader: %v", err)
	}
	if len(packet) < 8+8+16 {
		t.Fatalf("packet too short: %d", len(packet))
	}
	plain, next, err := DecapsulateWithNextHeader(sa, packet)
	if err != nil {
		t.Fatalf("DecapsulateWithNextHeader: %v", err)
	}
	if next != NextHeaderIPv6 || string(plain) != "hello over esp gcm" {
		t.Fatalf("plain=%q next=%d", plain, next)
	}
	packet[len(packet)-1] ^= 1
	if _, _, err := DecapsulateWithNextHeader(sa, packet); err == nil {
		t.Fatal("DecapsulateWithNextHeader succeeded after AEAD tag corruption")
	}
}

// TestAntiReplayWindow verifies the RFC 4303 §3.4.3 sliding window: fresh seqs
// are accepted, replays and out-of-window-old seqs are rejected, and the window
// slides forward.
func TestAntiReplayWindow(t *testing.T) {
	w := NewAntiReplayWindow(4)
	// seq 0 is never legitimate.
	if w.Accept(0) {
		t.Fatal("accepted seq 0")
	}
	if !w.Accept(1) {
		t.Fatal("rejected fresh seq 1")
	}
	if w.Accept(1) {
		t.Fatal("accepted replayed seq 1")
	}
	if !w.Accept(2) || !w.Accept(3) {
		t.Fatal("rejected fresh in-order seqs 2,3")
	}
	// Slide well past the window: an old seq (1) is now out of window.
	if !w.Accept(100) {
		t.Fatal("rejected forward slide to 100")
	}
	if w.Accept(1) {
		t.Fatal("accepted seq 1 after window slid past it")
	}
	// Within the window behind the head, a fresh seq is accepted; a dup rejected.
	if !w.Accept(99) {
		t.Fatal("rejected fresh in-window seq 99")
	}
	if w.Accept(99) {
		t.Fatal("accepted replayed seq 99")
	}
}

// TestSequenceNumberWrapErrors: NextSequenceNumber must refuse to wrap past
// 2^32-1, returning ErrSequenceExhausted so the caller can trigger a rekey.
func TestSequenceNumberWrapErrors(t *testing.T) {
	sa := NewSecurityAssociationCBC(0x1, "aes-cbc", bytes.Repeat([]byte{1}, 32), "hmac-sha256-128", bytes.Repeat([]byte{2}, 32))
	sa.SequenceNumber = 0xFFFFFFFF
	if _, err := sa.NextSequenceNumber(); err != ErrSequenceExhausted {
		t.Fatalf("NextSequenceNumber at MAX = %v, want ErrSequenceExhausted", err)
	}
	// Reset to one-before-MAX: the next call succeeds (returns MAX), the one
	// after errors.
	sa.SequenceNumber = 0xFFFFFFFE
	seq, err := sa.NextSequenceNumber()
	if err != nil || seq != 0xFFFFFFFF {
		t.Fatalf("NextSequenceNumber = %d, %v; want MAX, nil", seq, err)
	}
	if _, err := sa.NextSequenceNumber(); err != ErrSequenceExhausted {
		t.Fatalf("NextSequenceNumber after MAX = %v, want ErrSequenceExhausted", err)
	}
}

// TestDecapsulateRejectsReplayWithWindow: with a replay window attached, a
// second copy of an accepted ESP packet is rejected as a replay.
func TestDecapsulateRejectsReplayWithWindow(t *testing.T) {
	sa := NewSecurityAssociationCBC(0x11223344, "aes-cbc", bytes.Repeat([]byte{0x11}, 32), "hmac-sha256-128", bytes.Repeat([]byte{0x22}, 32))
	sa.ReplayWindow = NewAntiReplayWindow(32)
	pkt, err := EncapsulateWithNextHeader(sa, []byte("payload"), NextHeaderIPv4)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	if _, _, err := DecapsulateWithNextHeader(sa, cloneBytes(pkt)); err != nil {
		t.Fatalf("first decapsulate failed: %v", err)
	}
	if _, _, err := DecapsulateWithNextHeader(sa, cloneBytes(pkt)); err != ErrReplayDetected {
		t.Fatalf("replay decapsulate = %v, want ErrReplayDetected", err)
	}
}

func cloneBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// TestESPAESGCMMatchesIndependentComputation de-circularizes the AES-GCM ESP
// path. The other AEAD tests use the SAME SecurityAssociation to encrypt and
// decrypt, so a bug in the KEYMAT split, nonce (salt||explicit IV), AAD
// (SPI||seq) or plaintext framing would be invisible. Here we feed a known
// KEYMAT/payload/SPI/seq through our encapsulator and recompute the expected
// ciphertext+tag directly from the RFC 4106 layout using crypto/cipher.GCM,
// sharing only the stdlib AES-GCM primitive. The layouts are constructed from
// the RFC, not copied from the production code.
func TestESPAESGCMMatchesIndependentComputation(t *testing.T) {
	const spi = uint32(0x99aabbcc)
	const seq = uint32(7)
	nextHeader := byte(NextHeaderIPv6) // 41
	// 20-octet KEYMAT = 16-octet AES-128 key + 4-octet salt (RFC 4106 §8.1).
	keymat := []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x20, 0x30, 0x40,
	}
	// 6-octet payload -> paddedLen 8 -> zero pad bytes, so the plaintext framing
	// is unambiguous and independent of the production padding counter logic.
	payload := []byte{0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe}

	sa := NewSecurityAssociation(spi, "aes-gcm-16", keymat, "none", nil)
	packet, err := EncapsulateWithNextHeaderInto(nil, sa, seq, payload, nextHeader)
	if err != nil {
		t.Fatalf("EncapsulateWithNextHeaderInto: %v", err)
	}
	// packet layout: SPI(4) | seq(4) | explicit IV(8) | ciphertext | 16-octet tag
	if got := binary.BigEndian.Uint32(packet[0:4]); got != spi {
		t.Fatalf("SPI = %#x, want %#x", got, spi)
	}
	if got := binary.BigEndian.Uint32(packet[4:8]); got != seq {
		t.Fatalf("seq = %d, want %d", got, seq)
	}

	// Recompute independently per RFC 4106.
	key, salt := keymat[:16], keymat[16:20]
	iv := packet[8:16] // explicit IV chosen by our SA
	aad := packet[0:8] // SPI || 32-bit seq
	plain := make([]byte, 0, len(payload)+2)
	plain = append(plain, payload...)
	plain = append(plain, 0 /* pad length */, nextHeader)
	nonce := make([]byte, 0, len(salt)+len(iv))
	nonce = append(nonce, salt...)
	nonce = append(nonce, iv...)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCMWithTagSize(block, 16)
	if err != nil {
		t.Fatalf("NewGCMWithTagSize: %v", err)
	}
	expected := gcm.Seal(nil, nonce, plain, aad)
	if !bytes.Equal(packet[16:], expected) {
		t.Fatalf("ESP AES-GCM output diverges from independent RFC 4106 computation\n got: % X\n want: % X", packet[16:], expected)
	}

	// And confirm the SA decrypts to the original payload (round trip, for free).
	gotPayload, gotNext, err := DecapsulateWithNextHeader(sa, packet)
	if err != nil {
		t.Fatalf("DecapsulateWithNextHeader: %v", err)
	}
	if gotNext != nextHeader || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("round trip: payload=% X next=%d, want % X / %d", gotPayload, gotNext, payload, nextHeader)
	}
}

// TestESPAESGCMRejectsCorruptedAAD verifies the AAD (SPI/seq) is authenticated:
// flipping a bit in the seq after encryption must fail authentication, proving
// the AAD is actually fed to GCM (not silently dropped).
func TestESPAESGCMRejectsCorruptedAAD(t *testing.T) {
	sa := NewSecurityAssociation(0x10203040, "aes-gcm-16", bytes.Repeat([]byte{0x33}, 20), "none", nil)
	packet, err := EncapsulateWithNextHeaderInto(nil, sa, 1, []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, NextHeaderIPv4)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	// Corrupt the 32-bit sequence number in the AAD (byte 5, inside the seq field).
	packet[5] ^= 0x80
	if _, _, err := DecapsulateWithNextHeader(sa, packet); err == nil {
		t.Fatal("decapsulation succeeded after AAD (seq) corruption; AAD is not authenticated")
	}
}

// TestDecapsulateAcceptsNonSequentialPadding locks in the relaxed ESP RX
// padding check. An authenticated inbound ESP datagram whose pad bytes are NOT
// the RFC 4303 §2.4 1,2,3,… sequence (here 0-indexed, as the vohive binary
// itself emits on TX) must still be accepted: the datagram is fully
// authenticated, so the pad values carry no security meaning, and a stricter
// check would silently drop legitimate inbound ESP from a peer using a
// different padding convention. Matches the binary (0x12f00e0), which only
// validates that padLen fits.
func TestDecapsulateAcceptsNonSequentialPadding(t *testing.T) {
	const spi = uint32(0x99aabbcc)
	const seq = uint32(7)
	nextHeader := byte(NextHeaderIPv6)
	keymat := []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x20, 0x30, 0x40, // 16-byte AES-128 key + 4-byte salt (RFC 4106 §8.1)
	}
	payload := []byte{0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe}
	// 6-byte payload + 2 (padLen + nextHeader) = 8 → pad to a 16-byte block with
	// 8 pad bytes. Use a 0-indexed sequence (0..7), not the RFC 1,2,3,… form.
	const padLen = 8
	plain := make([]byte, 0, 16)
	plain = append(plain, payload...)
	for i := 0; i < padLen; i++ {
		plain = append(plain, byte(i)) // 0,1,…,7 — non-RFC, but authenticated
	}
	plain = append(plain, byte(padLen), nextHeader)

	sa := NewSecurityAssociation(spi, "aes-gcm-16", keymat, "none", nil)

	// Build the datagram independently per RFC 4106: SPI | seq | explicit IV | GCM.
	key, salt := keymat[:16], keymat[16:20]
	iv := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	aad := make([]byte, 8)
	binary.BigEndian.PutUint32(aad[0:4], spi)
	binary.BigEndian.PutUint32(aad[4:8], seq)
	nonce := append(append([]byte{}, salt...), iv...)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCMWithTagSize(block, 16)
	if err != nil {
		t.Fatalf("NewGCMWithTagSize: %v", err)
	}
	ct := gcm.Seal(nil, nonce, plain, aad)
	packet := make([]byte, 0, 8+8+len(ct))
	packet = append(packet, aad...) // SPI || seq
	packet = append(packet, iv...)  // explicit IV
	packet = append(packet, ct...)  // ciphertext + 16-octet tag

	gotPayload, gotNext, err := DecapsulateWithNextHeader(sa, packet)
	if err != nil {
		t.Fatalf("Decapsulate rejected authenticated ESP with 0-indexed padding: %v", err)
	}
	if gotNext != nextHeader || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("payload/next = % X / %d, want % X / %d", gotPayload, gotNext, payload, nextHeader)
	}
}
