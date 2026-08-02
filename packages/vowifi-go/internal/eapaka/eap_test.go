package eapaka

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestParseEncodeAKAPacket(t *testing.T) {
	raw := []byte{CodeRequest, 7, 0, 12, TypeAKA, SubtypeAKAChallenge, 0, 0, AttrRAND, 1, 0xAA, 0xBB}
	p, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Code != CodeRequest || p.Identifier != 7 || p.Type != TypeAKA || p.Subtype != SubtypeAKAChallenge {
		t.Fatalf("packet = %+v", p)
	}
	if !bytes.Equal(p.Data, raw[8:]) {
		t.Fatalf("Data = % X, want % X", p.Data, raw[8:])
	}
	if got := p.Encode(); !bytes.Equal(got, raw) {
		t.Fatalf("Encode = % X, want % X", got, raw)
	}
}

func TestParseAttributes(t *testing.T) {
	data := AppendAttributes(
		AttributeWithReserved(AttrRAND, bytes.Repeat([]byte{0x11}, 16)),
		ATMACPlaceholder(),
	)
	attrs, err := ParseAttributes(data)
	if err != nil {
		t.Fatalf("ParseAttributes: %v", err)
	}
	if got := attrs[AttrRAND].Length; got != 5 {
		t.Fatalf("AT_RAND length = %d, want 5", got)
	}
	if got := attrs[AttrMAC].Length; got != 5 {
		t.Fatalf("AT_MAC length = %d, want 5", got)
	}
	if _, ok := FindAttributeOffset(data, AttrMAC); !ok {
		t.Fatal("FindAttributeOffset(AT_MAC) = false")
	}
}

func TestOptionalAKAAttributesUseReservedPrefix(t *testing.T) {
	checkcode := bytes.Repeat([]byte{0xAB}, 20)
	data := AppendAttributes(ATCheckcode(checkcode), ATResultInd(), ATNotification(32768))
	attrs, err := ParseAttributes(data)
	if err != nil {
		t.Fatalf("ParseAttributes: %v", err)
	}
	if got := attrs[AttrCheckcode]; got == nil || len(got.Value) < 2 || !bytes.Equal(got.Value[2:], checkcode) {
		t.Fatalf("AT_CHECKCODE = %#v", got)
	}
	if got := attrs[AttrResultInd]; got == nil || len(got.Value) != 2 || !bytes.Equal(got.Value, []byte{0, 0}) {
		t.Fatalf("AT_RESULT_IND = %#v", got)
	}
	if got := attrs[AttrNotification]; got == nil || !bytes.Equal(got.Value, []byte{0x80, 0x00}) {
		t.Fatalf("AT_NOTIFICATION = %#v", got)
	}
}

func TestBuildSignedEAPResponseAndVerify(t *testing.T) {
	attrs := AppendAttributes(ATRES([]byte{1, 2, 3, 4}), ATMACPlaceholder())
	kAut := bytes.Repeat([]byte{0x22}, 16)
	signed, err := BuildSignedEAPResponse(TypeAKA, 9, SubtypeAKAChallenge, attrs, kAut)
	if err != nil {
		t.Fatalf("BuildSignedEAPResponse: %v", err)
	}
	if err := VerifyATMAC(signed, TypeAKA, kAut); err != nil {
		t.Fatalf("VerifyATMAC: %v", err)
	}
	signed[len(signed)-1] ^= 0x01
	if err := VerifyATMAC(signed, TypeAKA, kAut); err == nil {
		t.Fatal("VerifyATMAC succeeded after MAC corruption")
	}
}

// TestDeriveAKAKeysVector pins the full EAP-AKA key set to a binary-verified
// vector. The derivation matches the official binary's engine/crypto
// FIPS1862PRFSHA1 (MK = SHA1(identity|IK|CK); per-block XKEY update
// XKEY = XKEY + G(XKEY) + 1 mod 2^160), confirmed via ida-pro-mcp against
// handleEAP @ 0x133cfa0 / FIPS1862PRFSHA1.block @ 0x12e22e0.
func TestDeriveAKAKeysVector(t *testing.T) {
	ik := mustHex("00112233445566778899AABBCCDDEEFF")
	ck := mustHex("FFEEDDCCBBAA99887766554433221100")
	keys := DeriveAKAKeys("0555123456789@nai.epc.mnc260.mcc310.3gppnetwork.org", ik, ck)
	if len(keys.MK) != 20 || len(keys.KEncr) != 16 || len(keys.KAut) != 16 || len(keys.MSK) != 64 || len(keys.EMSK) != 64 {
		t.Fatalf("unexpected key lengths: %+v", keys)
	}
	assertHex(t, "MK", keys.MK, "2864929FB1EEE2DCDE9EDA8198CBD918CE533EE4")
	assertHex(t, "K_encr", keys.KEncr, "E4716C96D5DDCA8723FA5C7D5944426A")
	assertHex(t, "K_aut", keys.KAut, "8F32E2F09FB923133A8A5114829A9677")
	assertHex(t, "MSK", keys.MSK, "1D2EC4DBEB41B9103BAAB149AA6CB182EC89E175C185537E2FFF82B14B54C08DB71DA35E55FE13F56A930E0FCE08677075B0E8E66E2BFCF2E464DA414BF2E635")
	assertHex(t, "EMSK", keys.EMSK, "251458167B0CAC04471CCB7ED824B26CF80F41E2587A61E1E08C1D638E372A5E547C308E856FD818F8B79C7C2137D0A53A8665065F86B8B3A5DC5788575A2037")
}

func TestBuildSignedEAPResponseAKAPrimeRoundTrip(t *testing.T) {
	// AKA' uses a 32-byte K_aut and HMAC-SHA256 for AT_MAC (vs AKA's 16/SHA1).
	attrs := AppendAttributes(ATRES([]byte{1, 2, 3, 4}), ATMACPlaceholder())
	kAut := bytes.Repeat([]byte{0x33}, 32)
	signed, err := BuildSignedEAPResponse(TypeAKAPrime, 9, SubtypeAKAChallenge, attrs, kAut)
	if err != nil {
		t.Fatalf("BuildSignedEAPResponse: %v", err)
	}
	if err := VerifyATMAC(signed, TypeAKAPrime, kAut); err != nil {
		t.Fatalf("VerifyATMAC: %v", err)
	}
	signed[len(signed)-1] ^= 0x01
	if err := VerifyATMAC(signed, TypeAKAPrime, kAut); err == nil {
		t.Fatal("VerifyATMAC succeeded after MAC corruption")
	}
}

func TestDeriveAKAPrimeKeysRFC5448Case1(t *testing.T) {
	// RFC 5448 Appendix C, Case 1.
	ckPrime := mustHex("0093962D0DD84AA5684B045C9EDFFA04")
	ikPrime := mustHex("CCFC230CA74FCC96C0A5D61164F5A76C")
	keys := DeriveAKAPrimeKeys("0555444333222111", ikPrime, ckPrime)

	assertHex(t, "K_encr", keys.KEncr, "766FA0A6C317174B812D52FBCD11A179")
	assertHex(t, "K_aut", keys.KAut, "0842EA722FF6835BFA2032499FC3EC23C2F0E388B4F07543FFC677F1696D71EA")
	assertHex(t, "K_re", keys.KRe, "CF83AA8BC7E0ACED892ACC98E76A9B2095B558C7795C7094715CB3393AA7D17A")
	assertHex(t, "MSK", keys.MSK, "67C42D9AA56C1B79E295E3459FC3D187D42BE0BF818D3070E362C5E967A4D544E8ECFE19358AB3039AFF03B7C930588C055BABEE58A02650B067EC4E9347C75A")
	assertHex(t, "EMSK", keys.EMSK, "F861703CD775590E16C7679EA3874ADA866311DE290764D760CF76DF647EA01C313F69924BDD7650CA9BAC141EA075C4EF9E8029C0E290CDBAD5638B63BC23FB")
}

func TestFastReauthContextBuildReauthResponse(t *testing.T) {
	c := NewFastReauthContext()
	c.SaveReauthData("fast-id", []byte{1}, []byte{2}, []byte{3})
	if !c.CanUseReauth() {
		t.Fatal("CanUseReauth = false")
	}
	attrs, err := c.BuildReauthResponse([]byte{0xAA}, 0x1234, true)
	if err != nil {
		t.Fatalf("BuildReauthResponse: %v", err)
	}
	want := []byte{
		AttrCounter, 1, 0x12, 0x34,
		AttrCounterTooSmall, 1, 0, 0,
		AttrMAC, 5, 0, 0,
	}
	want = append(want, make([]byte, 16)...)
	if !bytes.Equal(attrs, want) {
		t.Fatalf("attrs = % X, want % X", attrs, want)
	}
	if !c.CounterSmall {
		t.Fatal("CounterSmall not recorded")
	}
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func lowerHex(s string) string {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func assertHex(t *testing.T, name string, got []byte, want string) {
	t.Helper()
	if hex.EncodeToString(got) != lowerHex(want) {
		t.Fatalf("%s = % X, want %s", name, got, want)
	}
}
