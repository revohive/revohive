package ipsec3gpp

import (
	"bytes"
	"context"
	"net"
	"testing"

	"github.com/iniwex5/vowifi-go/engine/driver"
)

func TestParseAndSelectSecurityMechanism(t *testing.T) {
	client, err := ParseSecurityMechanisms(`ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; prot=esp; spi-c=7; port-c=5062`)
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
	if selectedClient.SPIc != 7 || selectedClient.PortC != 5062 {
		t.Fatalf("selected client = %+v", selectedClient)
	}
	if selectedServer.SPIc != 11 || selectedServer.SPIs != 22 || selectedServer.PortC != 5060 || selectedServer.PortS != 5070 {
		t.Fatalf("selected server = %+v", selectedServer)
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

func TestNewPolicyAndInstallPolicy(t *testing.T) {
	policy, err := NewPolicy(PolicyConfig{
		LocalIP:   net.ParseIP("192.0.2.10"),
		RemoteIP:  net.ParseIP("198.51.100.20"),
		LocalPort: 5062,
		ClientOffer: SecurityMechanism{
			Alg:   "hmac-sha-1-96",
			EAlg:  "aes-cbc",
			Prot:  "esp",
			Mode:  "trans",
			SPIc:  7,
			PortC: 5062,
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
	if policy.InboundSPI != 11 || policy.OutboundSPI != 22 || policy.LocalPort != 5060 || policy.RemotePort != 5070 {
		t.Fatalf("policy = %+v", policy)
	}
	states, policies, err := XFRMConfigs(policy)
	if err != nil {
		t.Fatalf("XFRMConfigs: %v", err)
	}
	if len(states) != 2 || len(policies) != 2 {
		t.Fatalf("states=%d policies=%d", len(states), len(policies))
	}
	if states[0].SPI != 11 || states[0].LocalPort != 5070 || states[0].RemotePort != 5060 {
		t.Fatalf("inbound state = %+v", states[0])
	}
	if states[1].SPI != 22 || states[1].LocalPort != 5060 || states[1].RemotePort != 5070 {
		t.Fatalf("outbound state = %+v", states[1])
	}
	ops := &recordingXFRMOps{}
	cleanup, err := InstallPolicy(context.Background(), policy, ops)
	if err != nil {
		t.Fatalf("InstallPolicy: %v", err)
	}
	if len(ops.addedSA) != 2 || len(ops.addedSP) != 2 {
		t.Fatalf("installed SA=%d SP=%d", len(ops.addedSA), len(ops.addedSP))
	}
	if err := cleanup(); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if len(ops.deletedSP) != 2 || len(ops.deletedSA) != 2 {
		t.Fatalf("deleted SA=%d SP=%d", len(ops.deletedSA), len(ops.deletedSP))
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

type recordingXFRMOps struct {
	addedSA   []driver.XFRMSAConfig
	deletedSA []driver.XFRMSAConfig
	addedSP   []driver.XFRMSPConfig
	deletedSP []driver.XFRMSPConfig
}

func (o *recordingXFRMOps) AddSA(cfg driver.XFRMSAConfig) error {
	o.addedSA = append(o.addedSA, cfg)
	return nil
}

func (o *recordingXFRMOps) DelSA(cfg driver.XFRMSAConfig) error {
	o.deletedSA = append(o.deletedSA, cfg)
	return nil
}

func (o *recordingXFRMOps) AddSP(cfg driver.XFRMSPConfig) error {
	o.addedSP = append(o.addedSP, cfg)
	return nil
}

func (o *recordingXFRMOps) DelSP(cfg driver.XFRMSPConfig) error {
	o.deletedSP = append(o.deletedSP, cfg)
	return nil
}

func (o *recordingXFRMOps) AddXFRMInterface(string, int, string) error { return nil }

func (o *recordingXFRMOps) DelXFRMInterface(string) error { return nil }

func (o *recordingXFRMOps) FlushAll() error { return nil }
