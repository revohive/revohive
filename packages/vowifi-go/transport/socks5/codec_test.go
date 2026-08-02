package socks5

import (
	"bytes"
	"net"
	"testing"
)

func TestUDPDatagramRoundTrip(t *testing.T) {
	tests := []Address{
		{Host: "192.0.2.10", Port: 4500},
		{Host: "2001:db8::10", Port: 500},
		{Host: "epdg.example.test", Port: 500},
	}
	payload := []byte{0, 0, 0, 0, 1, 2, 3, 4}
	for _, destination := range tests {
		t.Run(destination.String(), func(t *testing.T) {
			wire, err := EncodeUDPDatagram(destination, payload)
			if err != nil {
				t.Fatalf("EncodeUDPDatagram: %v", err)
			}
			decoded, got, err := DecodeUDPDatagram(wire)
			if err != nil {
				t.Fatalf("DecodeUDPDatagram: %v", err)
			}
			if !decoded.Equal(destination) || !bytes.Equal(got, payload) {
				t.Fatalf("round trip = (%v, %x), want (%v, %x)", decoded, got, destination, payload)
			}
		})
	}
}

func TestDecodeUDPDatagramRejectsFragmentation(t *testing.T) {
	wire, err := EncodeUDPDatagram(Address{Host: "192.0.2.10", Port: 500}, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	wire[2] = 1
	if _, _, err := DecodeUDPDatagram(wire); err == nil {
		t.Fatal("fragmented SOCKS5 datagram was accepted")
	}
}

func TestNormalizeDNSServersDefaultsAndValidatesLiterals(t *testing.T) {
	servers, err := NormalizeDNSServers(nil)
	if err != nil {
		t.Fatalf("NormalizeDNSServers(default): %v", err)
	}
	if len(servers) != 2 || servers[0].String() != "1.1.1.1:53" || servers[1].String() != "8.8.8.8:53" {
		t.Fatalf("defaults = %#v", servers)
	}
	servers, err = NormalizeDNSServers([]string{"[2001:db8::53]:5353", "192.0.2.53"})
	if err != nil {
		t.Fatalf("NormalizeDNSServers(custom): %v", err)
	}
	if net.ParseIP(servers[0].Host) == nil || servers[0].Port != 5353 || servers[1].Port != 53 {
		t.Fatalf("custom = %#v", servers)
	}
	if _, err := NormalizeDNSServers([]string{"dns.example.test:53"}); err == nil {
		t.Fatal("hostname DNS server was accepted")
	}
}
