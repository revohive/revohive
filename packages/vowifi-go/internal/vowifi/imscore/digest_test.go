package imscore

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestParseDigestChallenge(t *testing.T) {
	got := ParseDigestChallenge(`Digest realm="ims.example", nonce="abcdef", algorithm=AKAv1-MD5, qop="auth"`)
	if got["realm"] != "ims.example" || got["nonce"] != "abcdef" || got["algorithm"] != "AKAv1-MD5" || got["qop"] != "auth" {
		t.Fatalf("challenge=%v", got)
	}
}

func TestComputeDigestResponseRFC2617Vector(t *testing.T) {
	got := ComputeDigestResponse(DigestResponseInput{
		Username: "Mufasa",
		Realm:    "testrealm@host.com",
		Password: "Circle Of Life",
		Method:   "GET",
		URI:      "/dir/index.html",
		Nonce:    "dcd98b7102dd2f0e8b11d0f600bfb0c093",
		QOP:      "auth",
		NC:       "00000001",
		CNonce:   "0a4f113b",
	})
	if got != "6629fae49393a05397450978507c4ef1" {
		t.Fatalf("digest=%s", got)
	}
}

func TestParseAKANonce(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	rand16, autn16, ok := ParseAKANonce(`"` + base64.StdEncoding.EncodeToString(raw) + `"`)
	if !ok {
		t.Fatal("ParseAKANonce ok=false")
	}
	if !bytes.Equal(rand16, raw[:16]) || !bytes.Equal(autn16, raw[16:32]) {
		t.Fatalf("rand=% x autn=% x", rand16, autn16)
	}
	if _, _, ok := ParseAKANonce(base64.StdEncoding.EncodeToString(raw[:8])); ok {
		t.Fatal("short AKA nonce ok=true")
	}
}

func TestComputeAKAv1MD5DigestResponse(t *testing.T) {
	nonce := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	got, err := ComputeAKAv1MD5DigestResponse(AKADigestResponseInput{
		Username: "001010123456789",
		Realm:    "ims.example",
		Method:   "REGISTER",
		URI:      "sip:ims.example",
		Nonce:    nonce,
		QOP:      "auth",
		NC:       "00000001",
		CNonce:   "0102030405060708",
		RES:      []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88},
	})
	if err != nil {
		t.Fatalf("ComputeAKAv1MD5DigestResponse: %v", err)
	}
	if got != "0a4e3b8ef5dd00469d73b3806a276843" {
		t.Fatalf("response=%s", got)
	}
}

func TestBuildAuthorizationAKAv1MD5(t *testing.T) {
	got := buildAuthorizationAKAv1MD5(
		" 001010123456789 ",
		" ims.example ",
		" nonce ",
		" sip:ims.example ",
		" response ",
		"",
		"auth",
		"00000001",
		"cnonce",
	)
	want := `Digest username="001010123456789",realm="ims.example",nonce="nonce",uri="sip:ims.example",response="response",algorithm=AKAv1-MD5,qop=auth,nc=00000001,cnonce="cnonce"`
	if got != want {
		t.Fatalf("authorization=%q want %q", got, want)
	}
}
