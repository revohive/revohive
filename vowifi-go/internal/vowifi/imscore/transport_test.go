package imscore

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
)

func TestServiceStartSIPUDPTransportReceivesInboundMESSAGE(t *testing.T) {
	tx, err := NewSIPUDPTransport(SIPUDPTransportConfig{
		UserAgent:  "vowifi-go-test",
		LocalHost:  "127.0.0.1",
		LocalPort:  0,
		RemoteAddr: "127.0.0.1:9",
		Timeout:    10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSIPUDPTransport: %v", err)
	}
	dispatch := &fakeDispatcher{}
	svc := NewService(Config{
		DeviceID:              "dev-1",
		IMSI:                  "001010123456789",
		Dispatch:              dispatch,
		SIPTransport:          tx,
		RegisterRetryInterval: time.Hour,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "127.0.0.1",
			Transport: "udp",
		},
		Now: func() time.Time { return time.Unix(600, 0) },
	})
	svc.registered.Store(true)
	if err := svc.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		if err := svc.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}()

	inboundAddr := tx.InboundAddr()
	if inboundAddr == "" {
		t.Fatal("inbound addr is empty")
	}
	serverAddr, err := net.ResolveUDPAddr("udp4", inboundAddr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr(%q): %v", inboundAddr, err)
	}
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer conn.Close()
	localAddr := conn.LocalAddr().(*net.UDPAddr)

	deliver := buildDeliverTPDUForTest(t, "+15551230000", "receiver")
	req := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x55, deliver, "+15551239999"), "receiver-call-1")
	req.PrependHeader(&sip.ViaHeader{
		ProtocolName:    "SIP",
		ProtocolVersion: "2.0",
		Transport:       "UDP",
		Host:            "127.0.0.1",
		Port:            localAddr.Port,
		Params: func() sip.HeaderParams {
			params := sip.NewParams()
			params.Add("branch", "z9hG4bK-receiver-test")
			params.Add("rport", "")
			return params
		}(),
	})

	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := conn.WriteTo([]byte(req.String()), serverAddr); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 4096)
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom response: %v", err)
	}
	if got := string(buf[:n]); !strings.Contains(got, "SIP/2.0 200 OK") {
		t.Fatalf("response:\n%s", got)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		events := dispatch.snapshot()
		if len(events) >= 2 {
			if events[0].Type() != eventhost.EventTypeSMSReady || events[1].Type() != eventhost.EventTypeSMSReceived {
				t.Fatalf("events=%+v", events)
			}
			received := events[1].(eventhost.SMSReceived)
			if received.Sender != "+15551230000" || received.Content != "receiver" {
				t.Fatalf("received=%+v", received)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for inbound SMS events: %+v", dispatch.snapshot())
}

func TestSIPUDPTransportListenHostUsesWildcardForTunnelAddresses(t *testing.T) {
	tests := []struct {
		name string
		host string
		want string
	}{
		{name: "loopback", host: "127.0.0.1", want: "127.0.0.1"},
		{name: "unspecified", host: "0.0.0.0", want: "0.0.0.0"},
		{name: "ipv4-tunnel", host: "192.0.2.10", want: "0.0.0.0"},
		{name: "ipv6-tunnel", host: "2001:db8::10", want: "::"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := listenHost(tc.host); got != tc.want {
				t.Fatalf("listenHost(%q)=%q want %q", tc.host, got, tc.want)
			}
		})
	}
}
