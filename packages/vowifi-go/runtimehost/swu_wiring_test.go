package runtimehost

import (
	"reflect"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/internal/swu"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
	"github.com/iniwex5/vowifi-go/runtimehost/identity"
)

func TestBuildSWUConfigUsesCarrierNeutralDefaultsWithoutPreset(t *testing.T) {
	prepared := identity.PreparedSession{
		Profile:  identity.Profile{IMSI: "262022617582708", MCC: "262", MNC: "02"},
		EPDGAddr: "139.7.117.170:500",
	}
	reconnect := make(chan string, 1)
	cfg, err := buildSWUConfig(StartRequest{
		DeviceID: "dev-1",
		TraceID:  "trace-1",
		Prepared: &prepared,
		SIM:      NewReaderSIMAdapter(runtimeHostTestAKAProvider{}),
		ReconnectHandler: func(reason string) {
			reconnect <- reason
		},
	})
	if err != nil {
		t.Fatalf("buildSWUConfig: %v", err)
	}
	if !reflect.DeepEqual(cfg.IKEProposals, swu.DefaultIKEProposals) {
		t.Fatalf("IKEProposals = %#v, want %#v", cfg.IKEProposals, swu.DefaultIKEProposals)
	}
	if !reflect.DeepEqual(cfg.ESPProposals, swu.DefaultESPProposals) {
		t.Fatalf("ESPProposals = %#v, want %#v", cfg.ESPProposals, swu.DefaultESPProposals)
	}
	if cfg.APN != "ims" {
		t.Fatalf("APN = %q, want ims", cfg.APN)
	}
	if cfg.IPStack != "dual" || cfg.AKAChallengeMode != "minimal" {
		t.Fatalf("neutral SWu modes: IPStack=%q AKAChallengeMode=%q", cfg.IPStack, cfg.AKAChallengeMode)
	}
	if cfg.OnSessionDown == nil {
		t.Fatal("OnSessionDown callback was not wired")
	}
	cfg.OnSessionDown()
	select {
	case reason := <-reconnect:
		if reason != "swu_session_down" {
			t.Fatalf("reconnect reason = %q, want swu_session_down", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("OnSessionDown did not invoke the runtime reconnect handler")
	}
}

func TestBuildSWUConfigWiresSOCKS5TransportAndProxyDNS(t *testing.T) {
	prepared := identity.PreparedSession{
		Profile:  identity.Profile{IMSI: "262022617582708", MCC: "262", MNC: "02"},
		EPDGAddr: "epdg.example.test",
	}
	cfg, err := buildSWUConfig(StartRequest{
		DeviceID: "dev-1",
		TraceID:  "trace-1",
		Prepared: &prepared,
		SIM:      NewReaderSIMAdapter(runtimeHostTestAKAProvider{}),
		Proxy: &ProxyConfig{
			ID:         "proxy-de",
			Addr:       "proxy.example.test:1080",
			Username:   "alice",
			Password:   "secret",
			DNSServers: []string{"192.0.2.53"},
			Enabled:    true,
		},
	})
	if err != nil {
		t.Fatalf("buildSWUConfig: %v", err)
	}
	if cfg.Transport.Mode != swutransport.TransportModeSOCKS5 || cfg.Transport.SOCKS5 == nil {
		t.Fatalf("transport = %#v", cfg.Transport)
	}
	if cfg.Transport.SOCKS5.ID != "proxy-de" || cfg.Transport.SOCKS5.Addr != "proxy.example.test:1080" ||
		!reflect.DeepEqual(cfg.Transport.SOCKS5.DNSServers, []string{"192.0.2.53:53"}) {
		t.Fatalf("SOCKS5 config = %#v", cfg.Transport.SOCKS5)
	}
	if cfg.RemoteAddr != "epdg.example.test:500" {
		t.Fatalf("RemoteAddr = %q", cfg.RemoteAddr)
	}
}

func TestBuildSWUConfigRejectsDisabledSelectedProxy(t *testing.T) {
	prepared := identity.PreparedSession{
		Profile:  identity.Profile{IMSI: "262022617582708", MCC: "262", MNC: "02"},
		EPDGAddr: "epdg.example.test",
	}
	_, err := buildSWUConfig(StartRequest{
		Prepared: &prepared,
		SIM:      NewReaderSIMAdapter(runtimeHostTestAKAProvider{}),
		Proxy:    &ProxyConfig{ID: "proxy-de", Addr: "127.0.0.1:1080", Enabled: false},
	})
	if err == nil {
		t.Fatal("disabled selected proxy was accepted")
	}
}
