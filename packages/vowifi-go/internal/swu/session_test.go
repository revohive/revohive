package swu

import (
	"context"
	"encoding/binary"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"net"
	"testing"
	"time"
)

func TestNewSessionSeedsFastReauth(t *testing.T) {
	cfg := &Config{
		FastReauthID:    "fast-id",
		FastReauthMK:    []byte{1, 2, 3},
		FastReauthKEncr: []byte{4, 5},
		FastReauthKAut:  []byte{6, 7},
	}
	s := NewSession(cfg, nil)
	if s == nil || s.fastReauthCtx == nil || !s.fastReauthCtx.CanUseReauth() {
		t.Fatalf("NewSession fast reauth not initialized: %#v", s)
	}
	if s.spii == 0 {
		t.Fatal("SPIi not initialized")
	}
}

func TestBuildAlgorithmPlan(t *testing.T) {
	plan := buildAlgorithmPlan(&Config{
		AllowEncryption: true,
		IKEProposals:    []string{"ike-aes256-sha256"},
		ESPProposals:    []string{"esp-aes256-sha256"},
	})
	if !plan.allowsEncryption("ike") || !plan.allowsEncryption("esp") {
		t.Fatalf("plan should allow ike and esp: %#v", plan)
	}
	if plan.effectiveAlgSetLabel() != "ike+esp" {
		t.Fatalf("label = %q", plan.effectiveAlgSetLabel())
	}

	plain := buildAlgorithmPlan(&Config{AllowEncryption: true, AlgorithmPolicy: "plain"})
	if plain.allowsEncryption("ike") {
		t.Fatal("plain policy should disable encryption")
	}
}

func TestNegotiatedAuthLifetimeDrivesRekeyAndReauthIntervals(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	s.cfg.ChildSARekeyIntervalSeconds = 111
	s.cfg.IKESARekeyIntervalSeconds = 222
	s.cfg.ReauthIntervalSeconds = 2000

	if err := s.applyAuthLifetime(1000, "test", false); err != nil {
		t.Fatalf("applyAuthLifetime: %v", err)
	}
	if got := s.authLifetimeIntervalSeconds(); got != 1000 {
		t.Fatalf("authLifetime = %d, want 1000", got)
	}
	if got := s.childSARekeyIntervalSeconds(); got != 800 {
		t.Fatalf("childSARekeyIntervalSeconds = %d, want 800", got)
	}
	if got := s.ikeSARekeyIntervalSeconds(); got != 875 {
		t.Fatalf("ikeSARekeyIntervalSeconds = %d, want 875", got)
	}
	if got := s.reauthIntervalSeconds(); got != 900 {
		t.Fatalf("reauthIntervalSeconds = %d, want 900", got)
	}

	s.cfg.ReauthIntervalSeconds = 120
	if got := s.reauthIntervalSeconds(); got != 120 {
		t.Fatalf("short configured reauthIntervalSeconds = %d, want 120", got)
	}
}

func TestDefaultSALifetimeArmsRekeyAndReauthIntervals(t *testing.T) {
	s := NewSession(&Config{}, nil)
	if got, want := s.childSARekeyIntervalSeconds(), 23040; got != want {
		t.Fatalf("childSARekeyIntervalSeconds = %d, want %d", got, want)
	}
	if got, want := s.ikeSARekeyIntervalSeconds(), 25200; got != want {
		t.Fatalf("ikeSARekeyIntervalSeconds = %d, want %d", got, want)
	}
	if got, want := s.reauthIntervalSeconds(), 25920; got != want {
		t.Fatalf("reauthIntervalSeconds = %d, want %d", got, want)
	}
}

func TestAuthLifetimeSecondsFromNotify(t *testing.T) {
	data := make([]byte, 4)
	binary.BigEndian.PutUint32(data, 28800)
	notify := &ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyAuthLifetime, Data: data}
	if got, err := authLifetimeSecondsFromNotify(notify); err != nil || got != 28800 {
		t.Fatalf("authLifetimeSecondsFromNotify = %d, %v; want 28800, nil", got, err)
	}

	zero := &ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyAuthLifetime, Data: []byte{0, 0, 0, 0}}
	if got, err := authLifetimeSecondsFromNotify(zero); err != nil || got != 1 {
		t.Fatalf("zero AUTH_LIFETIME = %d, %v; want 1, nil", got, err)
	}

	invalid := &ikev2.EncryptedPayloadNotify{
		ProtocolID: ikev2.ProtocolIKE,
		NotifyType: ikev2.NotifyAuthLifetime,
		Data:       data,
	}
	if _, err := authLifetimeSecondsFromNotify(invalid); err == nil {
		t.Fatal("AUTH_LIFETIME with IKE protocol ID was accepted")
	}
	invalid = &ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyAuthLifetime, Data: data[:3]}
	if _, err := authLifetimeSecondsFromNotify(invalid); err == nil {
		t.Fatal("short AUTH_LIFETIME was accepted")
	}
}

func TestSameCPNetworkConfigComparesAddressSets(t *testing.T) {
	left := ikev2.CPConfig{
		IPv4Addrs: []net.IP{net.ParseIP("192.0.2.10")},
		IPv6Addrs: []net.IP{net.ParseIP("2001:db8::10"), net.ParseIP("2001:db8::11")},
		DNS:       []net.IP{net.ParseIP("2001:db8::53"), net.ParseIP("192.0.2.53")},
		Raw:       []ikev2.CPAttribute{{Type: 999, Value: []byte{1}}},
	}
	right := ikev2.CPConfig{
		IPv4Addrs: []net.IP{net.IPv4(192, 0, 2, 10)},
		IPv6Addrs: []net.IP{net.ParseIP("2001:db8::11"), net.ParseIP("2001:db8::10")},
		DNS:       []net.IP{net.IPv4(192, 0, 2, 53), net.ParseIP("2001:db8::53")},
		Raw:       []ikev2.CPAttribute{{Type: 1000, Value: []byte{2}}},
	}
	if !sameCPNetworkConfig(left, right) {
		t.Fatal("semantically equal CP network configurations did not match")
	}

	right.IPv6Addrs[0] = net.ParseIP("2001:db8::12")
	if sameCPNetworkConfig(left, right) {
		t.Fatal("changed internal address was accepted for in-place reauthentication")
	}
	right.IPv6Addrs[0] = net.ParseIP("2001:db8::11")
	right.DNS = right.DNS[:1]
	if sameCPNetworkConfig(left, right) {
		t.Fatal("changed DNS configuration was accepted for in-place reauthentication")
	}
}

func TestIKEReauthFailureSignalsSessionDown(t *testing.T) {
	down := make(chan struct{}, 1)
	s := NewSession(&Config{OnSessionDown: func() { down <- struct{}{} }}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.runIKEReauthLoop(ctx, 0)
	s.Reauthenticate()
	select {
	case <-down:
		// A failed full reauthentication must escape to the runtime recovery loop.
	case <-time.After(time.Second):
		t.Fatal("failed IKE reauthentication did not signal session down")
	}
}

func TestSessionDownCallbackRunsOnce(t *testing.T) {
	down := make(chan struct{}, 2)
	s := NewSession(&Config{OnSessionDown: func() { down <- struct{}{} }}, nil)
	s.triggerSessionDown()
	s.triggerSessionDown()
	select {
	case <-down:
	case <-time.After(time.Second):
		t.Fatal("session-down callback was not invoked")
	}
	select {
	case <-down:
		t.Fatal("session-down callback was invoked more than once")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestCurrentEAPIdentityBuildsNAIFromIMSI(t *testing.T) {
	s := NewSession(&Config{IMSI: "001010123456789", MCC: "001", MNC: "01"}, nil)
	if got, want := s.currentEAPIdentity(), "0001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org"; got != want {
		t.Fatalf("currentEAPIdentity() = %q, want %q", got, want)
	}

	s = NewSession(&Config{
		IMSI:         "001010123456789",
		MCC:          "001",
		MNC:          "01",
		FastReauthID: "fast@example.test",
	}, nil)
	if got := s.currentEAPIdentity(); got != "fast@example.test" {
		t.Fatalf("currentEAPIdentity() = %q, want fast reauth ID", got)
	}
}
