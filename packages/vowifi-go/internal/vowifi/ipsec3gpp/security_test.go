package ipsec3gpp

import (
	"bytes"
	"net"
	"testing"
)

func TestParseAndSelectSecurityMechanism(t *testing.T) {
	client, err := ParseSecurityMechanisms(`ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; prot=esp; spi-c=7; spi-s=8; port-c=5062; port-s=5064`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms client: %v", err)
	}
	server, err := ParseSecurityMechanisms(`ipsec-3gpp; alg=hmac-md5-96; ealg=null; spi-c=1; spi-s=2, ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=11; spi-s=22; port-c=5060; port-s=5070`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms server: %v", err)
	}
	selectedClient, selectedServer, err := SelectSecurityMechanismPair(client, server, true)
	if err != nil {
		t.Fatalf("SelectSecurityMechanismPair: %v", err)
	}
	if selectedClient.SPIc != 7 || selectedClient.SPIs != 8 || selectedClient.PortC != 5062 || selectedClient.PortS != 5064 {
		t.Fatalf("selected client = %+v", selectedClient)
	}
	if selectedServer.SPIc != 11 || selectedServer.SPIs != 22 || selectedServer.PortC != 5060 || selectedServer.PortS != 5070 {
		t.Fatalf("selected server = %+v", selectedServer)
	}
}

func TestSelectSecurityMechanismPairDefaultsMissingEncryptionToNull(t *testing.T) {
	client, err := ParseSecurityMechanisms(`ipsec-3gpp; alg=hmac-md5-96; ealg=null; spi-c=4016352514; spi-s=3228772543; port-c=61664; port-s=56991`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms client: %v", err)
	}
	server, err := ParseSecurityMechanisms(`ipsec-3gpp;q=0.088;alg=hmac-md5-96;mod=trans;spi-c=216257132;spi-s=205126791;port-c=6056;port-s=6060`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms server: %v", err)
	}
	selectedClient, selectedServer, err := SelectSecurityMechanismPair(client, server, true)
	if err != nil {
		t.Fatalf("SelectSecurityMechanismPair: %v", err)
	}
	if selectedClient.EAlg != "null" || selectedServer.EAlg != "null" {
		t.Fatalf("selected ealg client=%q server=%q", selectedClient.EAlg, selectedServer.EAlg)
	}
	if selectedServer.Prot != "esp" || selectedServer.Mode != "trans" {
		t.Fatalf("selected server defaults = %+v", selectedServer)
	}
	policy, err := NewPolicy(PolicyConfig{
		LocalIP:     net.ParseIP("2001:db8::10"),
		RemoteIP:    net.ParseIP("2001:db8::20"),
		ClientOffer: selectedClient,
		ServerOffer: selectedServer,
		CK:          bytes.Repeat([]byte{0xa1}, 16),
		IK:          bytes.Repeat([]byte{0xb2}, 16),
		Replay:      32,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	if policy.FlowC.AuthAlg != "hmac-md5-96" || policy.FlowC.EncAlg != "null" {
		t.Fatalf("flow-c algorithms = %+v", policy.FlowC)
	}
	if policy.FlowC.LocalPort != 61664 || policy.FlowC.RemotePort != 6060 || policy.FlowC.OutboundSPI != 205126791 || policy.FlowC.InboundSPI != 4016352514 {
		t.Fatalf("flow-c = %+v", policy.FlowC)
	}
	if policy.FlowS.LocalPort != 56991 || policy.FlowS.RemotePort != 6056 || policy.FlowS.OutboundSPI != 216257132 || policy.FlowS.InboundSPI != 3228772543 {
		t.Fatalf("flow-s = %+v", policy.FlowS)
	}
}

func TestSelectSecurityMechanismPairInfersMissingAuthenticationAlgorithmFromClient(t *testing.T) {
	client, err := ParseSecurityMechanisms(`ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7; spi-s=8; port-c=5062; port-s=5064`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms client: %v", err)
	}
	server, err := ParseSecurityMechanisms(`ipsec-3gpp; ealg=aes-cbc; spi-c=11; spi-s=22; port-c=5060; port-s=5070`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms server: %v", err)
	}
	selectedClient, selectedServer, err := SelectSecurityMechanismPair(client, server, true)
	if err != nil {
		t.Fatalf("SelectSecurityMechanismPair: %v", err)
	}
	if selectedClient.Alg != "hmac-sha-1-96" || selectedServer.Alg != "hmac-sha-1-96" {
		t.Fatalf("selected algorithms client=%q server=%q", selectedClient.Alg, selectedServer.Alg)
	}
}

func TestSelectSecurityMechanismPairStrictRejectsUnadvertisedSupportedOffer(t *testing.T) {
	client, err := ParseSecurityMechanisms(`ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7; spi-s=8; port-c=5062; port-s=5064`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms client: %v", err)
	}
	server, err := ParseSecurityMechanisms(`ipsec-3gpp; alg=hmac-md5-96; ealg=null; spi-c=11; spi-s=22; port-c=5060; port-s=5070`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms server: %v", err)
	}
	if _, _, err := SelectSecurityMechanismPair(client, server, true); err == nil {
		t.Fatal("strict selection accepted an unadvertised Security-Server algorithm pair")
	}
}

func TestSelectSecurityMechanismPairPermissiveAcceptsLocallySupportedOffer(t *testing.T) {
	client, err := ParseSecurityMechanisms(`ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7; spi-s=8; port-c=5062; port-s=5064`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms client: %v", err)
	}
	server, err := ParseSecurityMechanisms(`ipsec-3gpp; alg=hmac-md5-96; ealg=null; spi-c=11; spi-s=22; port-c=5060; port-s=5070`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms server: %v", err)
	}
	selectedClient, selectedServer, err := SelectSecurityMechanismPair(client, server, false)
	if err != nil {
		t.Fatalf("SelectSecurityMechanismPair: %v", err)
	}
	if selectedClient.Alg != "hmac-md5-96" || selectedClient.EAlg != "null" || selectedServer.Alg != "hmac-md5-96" || selectedServer.EAlg != "null" {
		t.Fatalf("selected client=%+v server=%+v", selectedClient, selectedServer)
	}
	if selectedClient.SPIc != 7 || selectedClient.SPIs != 8 || selectedClient.PortC != 5062 || selectedClient.PortS != 5064 {
		t.Fatalf("permissive selection lost client transport parameters: %+v", selectedClient)
	}
	if _, err := NewPolicy(PolicyConfig{
		LocalIP:     net.ParseIP("192.0.2.10"),
		RemoteIP:    net.ParseIP("198.51.100.20"),
		ClientOffer: selectedClient,
		ServerOffer: selectedServer,
		CK:          bytes.Repeat([]byte{0xa1}, 16),
		IK:          bytes.Repeat([]byte{0xb2}, 16),
		Replay:      32,
	}); err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
}

func TestSelectSecurityMechanismPairPermissiveRejectsUnsupportedOffer(t *testing.T) {
	client, err := ParseSecurityMechanisms(`ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7; spi-s=8; port-c=5062; port-s=5064`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms client: %v", err)
	}
	server, err := ParseSecurityMechanisms(`ipsec-3gpp; alg=hmac-sha-256-128; ealg=aes-gcm; spi-c=11; spi-s=22; port-c=5060; port-s=5070`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms server: %v", err)
	}
	if _, _, err := SelectSecurityMechanismPair(client, server, false); err == nil {
		t.Fatal("permissive selection accepted locally unsupported algorithms")
	}
}

func TestSelectSecurityMechanismPairUsesQAndEncryptedOfferPreference(t *testing.T) {
	client, err := ParseSecurityMechanisms(`ipsec-3gpp; alg=hmac-md5-96; ealg=null; spi-c=7; spi-s=8; port-c=5062; port-s=5064, ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7; spi-s=8; port-c=5062; port-s=5064`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms client: %v", err)
	}
	server, err := ParseSecurityMechanisms(`ipsec-3gpp; q=1; alg=hmac-md5-96; ealg=null; spi-c=11; spi-s=22; port-c=5060; port-s=5070, ipsec-3gpp; q=0.95; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=33; spi-s=44; port-c=5080; port-s=5090`)
	if err != nil {
		t.Fatalf("ParseSecurityMechanisms server: %v", err)
	}
	_, selectedServer, err := SelectSecurityMechanismPair(client, server, true)
	if err != nil {
		t.Fatalf("SelectSecurityMechanismPair: %v", err)
	}
	if selectedServer.SPIc != 33 || selectedServer.EAlg != "aes-cbc" {
		t.Fatalf("selected server = %+v, want encrypted offer with q bonus", selectedServer)
	}
}

func TestDeriveSecureChannelKeys(t *testing.T) {
	ck := bytes.Repeat([]byte{0xa1}, 16)
	ik := bytes.Repeat([]byte{0xb2}, 16)
	auth, enc, err := DeriveSecureChannelKeys(ck, ik, "hmac-sha-1-96", "aes-cbc")
	if err != nil {
		t.Fatalf("DeriveSecureChannelKeys: %v", err)
	}
	if len(auth) != 20 || !bytes.Equal(auth[:16], ik) || !bytes.Equal(auth[16:], []byte{0, 0, 0, 0}) {
		t.Fatalf("auth key = % x", auth)
	}
	if !bytes.Equal(enc, ck) {
		t.Fatalf("enc key = % x", enc)
	}
	des, err := Derive3DESKeyFromCK([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	if err != nil {
		t.Fatalf("Derive3DESKeyFromCK: %v", err)
	}
	if len(des) != 24 {
		t.Fatalf("3DES len=%d", len(des))
	}
	for i, b := range des {
		if bitsOnesCount8(b)%2 != 1 {
			t.Fatalf("3DES byte %d has even parity: %08b", i, b)
		}
	}
}

func TestNewPolicyBuildsDualFlows(t *testing.T) {
	policy, err := NewPolicy(PolicyConfig{
		LocalIP:  net.ParseIP("192.0.2.10"),
		RemoteIP: net.ParseIP("198.51.100.20"),
		ClientOffer: SecurityMechanism{
			Alg:   "hmac-sha-1-96",
			EAlg:  "aes-cbc",
			Prot:  "esp",
			Mode:  "trans",
			SPIc:  7,
			SPIs:  8,
			PortC: 5062,
			PortS: 5064,
		},
		ServerOffer: SecurityMechanism{
			Alg:   "hmac-sha-1-96",
			EAlg:  "aes-cbc",
			Prot:  "esp",
			Mode:  "trans",
			SPIc:  11,
			SPIs:  22,
			PortC: 5060,
			PortS: 5070,
		},
		CK:     bytes.Repeat([]byte{0xa1}, 16),
		IK:     bytes.Repeat([]byte{0xb2}, 16),
		Replay: 32,
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	if policy.FlowC.InboundSPI != 7 || policy.FlowC.OutboundSPI != 22 || policy.FlowC.LocalPort != 5062 || policy.FlowC.RemotePort != 5070 {
		t.Fatalf("policy = %+v", policy)
	}
	if policy.FlowS.InboundSPI != 8 || policy.FlowS.OutboundSPI != 11 || policy.FlowS.LocalPort != 5064 || policy.FlowS.RemotePort != 5060 {
		t.Fatalf("policy = %+v", policy)
	}
}

func TestNewPolicyRejectsIncompleteSecurityAgreement(t *testing.T) {
	_, err := NewPolicy(PolicyConfig{
		LocalIP:  net.ParseIP("192.0.2.10"),
		RemoteIP: net.ParseIP("198.51.100.20"),
		ClientOffer: SecurityMechanism{
			Alg: "hmac-sha-1-96", EAlg: "aes-cbc", Prot: "esp", Mode: "trans",
			SPIc: 7, PortC: 5062,
		},
		ServerOffer: SecurityMechanism{
			Alg: "hmac-sha-1-96", EAlg: "aes-cbc", Prot: "esp", Mode: "trans",
			SPIc: 11, SPIs: 22, PortC: 5060, PortS: 5070,
		},
		CK: bytes.Repeat([]byte{0xa1}, 16),
		IK: bytes.Repeat([]byte{0xb2}, 16),
	})
	if err == nil {
		t.Fatal("NewPolicy accepted incomplete Security-Client")
	}
}

func bitsOnesCount8(v byte) int {
	n := 0
	for v != 0 {
		n += int(v & 1)
		v >>= 1
	}
	return n
}
