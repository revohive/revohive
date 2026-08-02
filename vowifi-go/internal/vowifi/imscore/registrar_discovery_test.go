package imscore

import (
	"context"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	imsnet "github.com/iniwex5/vowifi-go/internal/vowifi/netstack"
	"golang.org/x/net/dns/dnsmessage"
)

type fakeDNSRecord struct {
	typeCode dnsmessage.Type
	ip       net.IP
	port     uint16
	target   string
}

type fakeDNSHandler func(dnsmessage.Question) []fakeDNSRecord

func TestDiscoverRegistrarViaSWuDNSRequiresSameFamilyCPDNS(t *testing.T) {
	_, err := discoverRegistrarViaSWuDNS(
		context.Background(), nil, net.ParseIP("2001:db8::10"),
		[]net.IP{net.ParseIP("198.51.100.53")}, "ims.example",
	)
	if err == nil || !strings.Contains(err.Error(), "CP DNS server unavailable") {
		t.Fatalf("discoverRegistrarViaSWuDNS() error = %v", err)
	}
}

func TestSIPNetworkTransportDiscoversIPv4RegistrarFromPCSCFHost(t *testing.T) {
	clientEndpoint, serverEndpoint := newSIPMemoryEndpointPair()
	clientIP := net.ParseIP("192.0.2.10")
	dnsIP := net.ParseIP("198.51.100.53")
	registrarIP := net.ParseIP("198.51.100.20")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	startSWuDNSServer(t, ctx, serverEndpoint, dnsIP, func(question dnsmessage.Question) []fakeDNSRecord {
		if question.Name.String() == "pcscf.ims.example." && question.Type == dnsmessage.TypeA {
			return []fakeDNSRecord{{typeCode: dnsmessage.TypeA, ip: registrarIP}}
		}
		return nil
	})

	tx, err := NewSIPNetworkTransport(SIPNetworkTransportConfig{
		UserAgent:           "dns-a-test",
		LocalHost:           clientIP.String(),
		LocalPort:           53520,
		RegistrarDomain:     "ims.example",
		DNSServers:          []net.IP{net.ParseIP("2001:db8::53"), dnsIP},
		InnerPacketEndpoint: clientEndpoint,
	})
	if err != nil {
		t.Fatalf("NewSIPNetworkTransport: %v", err)
	}
	defer tx.Close()
	want := []string{"198.51.100.20:5060"}
	if got := tx.RegistrarCandidates(); !reflect.DeepEqual(got, want) {
		t.Fatalf("RegistrarCandidates()=%v want %v", got, want)
	}
	if got := tx.RemoteAddr(); got != want[0] {
		t.Fatalf("RemoteAddr()=%q want %q", got, want[0])
	}
}

func TestSIPNetworkTransportDiscoversIPv6SRVCandidatesAndServiceOwnsFailover(t *testing.T) {
	clientEndpoint, serverEndpoint := newSIPMemoryEndpointPair()
	clientIP := net.ParseIP("2001:db8::10")
	dnsIP := net.ParseIP("2001:db8::53")
	registrarIPs := []net.IP{net.ParseIP("2001:db8::20"), net.ParseIP("2001:db8::30")}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	startSWuDNSServer(t, ctx, serverEndpoint, dnsIP, func(question dnsmessage.Question) []fakeDNSRecord {
		switch {
		case question.Name.String() == "_sip._udp.ims.example." && question.Type == dnsmessage.TypeSRV:
			return []fakeDNSRecord{{typeCode: dnsmessage.TypeSRV, port: 5070, target: "pcscf-a.ims.example."}}
		case question.Name.String() == "pcscf-a.ims.example." && question.Type == dnsmessage.TypeAAAA:
			return []fakeDNSRecord{
				{typeCode: dnsmessage.TypeAAAA, ip: registrarIPs[0]},
				{typeCode: dnsmessage.TypeAAAA, ip: registrarIPs[1]},
			}
		}
		return nil
	})

	tx, err := NewSIPNetworkTransport(SIPNetworkTransportConfig{
		UserAgent:           "dns-srv-test",
		LocalHost:           clientIP.String(),
		LocalPort:           53520,
		RegistrarDomain:     "ims.example",
		DNSServers:          []net.IP{dnsIP},
		InnerPacketEndpoint: clientEndpoint,
	})
	if err != nil {
		t.Fatalf("NewSIPNetworkTransport: %v", err)
	}
	defer tx.Close()
	want := []string{"[2001:db8::20]:5070", "[2001:db8::30]:5070"}
	if got := tx.RegistrarCandidates(); !reflect.DeepEqual(got, want) {
		t.Fatalf("RegistrarCandidates()=%v want %v", got, want)
	}

	svc := NewService(Config{
		SIPTransport: tx,
		SIP: SIPMessageConfig{
			Domain:              "ims.example",
			LocalHost:           clientIP.String(),
			LocalPort:           53520,
			RemoteAddr:          want[0],
			RegistrarCandidates: tx.RegistrarCandidates(),
			Transport:           "udp",
			SecAgreeMode:        "off",
		},
	})
	switched, err := svc.advanceRegistrarForNextRetry(ctx, &RegisterTransportError{
		Operation: registerInitial.String(),
		Err:       errors.New("registrar unavailable"),
	})
	if err != nil || !switched {
		t.Fatalf("advanceRegistrarForNextRetry() switched=%t error=%v", switched, err)
	}
	if got := svc.currentRegistrar(); got != want[1] {
		t.Fatalf("Service current registrar=%q want %q", got, want[1])
	}
	if got := tx.RemoteAddr(); got != want[1] {
		t.Fatalf("transport remote=%q want %q", got, want[1])
	}
}

func startSWuDNSServer(t *testing.T, ctx context.Context, endpoint imsnet.PacketEndpoint, ip net.IP, handler fakeDNSHandler) {
	t.Helper()
	cfg := imsnet.Config{Endpoint: endpoint}
	networkName := "udp6"
	if ip.To4() != nil {
		cfg.LocalIPv4 = ip
		networkName = "udp4"
	} else {
		cfg.LocalIPv6 = ip
	}
	network, err := imsnet.NewNetwork(ctx, cfg)
	if err != nil {
		t.Fatalf("NewNetwork DNS server: %v", err)
	}
	packetConn, err := network.ListenPacket(ctx, networkName, &net.UDPAddr{IP: ip, Port: 53})
	if err != nil {
		_ = network.Close()
		t.Fatalf("DNS server ListenPacket: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, source, readErr := packetConn.ReadFrom(buf)
			if readErr != nil {
				return
			}
			response, buildErr := buildFakeDNSResponse(buf[:n], handler)
			if buildErr != nil {
				continue
			}
			if _, writeErr := packetConn.WriteTo(response, source); writeErr != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = network.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("DNS server did not stop")
		}
	})
}

func buildFakeDNSResponse(query []byte, handler fakeDNSHandler) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	question, err := parser.Question()
	if err != nil {
		return nil, err
	}
	records := handler(question)
	rcode := dnsmessage.RCodeSuccess
	if records == nil {
		rcode = dnsmessage.RCodeNameError
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 header.ID,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   header.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	builder.EnableCompression()
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	if err := builder.Question(question); err != nil {
		return nil, err
	}
	if err := builder.StartAnswers(); err != nil {
		return nil, err
	}
	for _, record := range records {
		recordHeader := dnsmessage.ResourceHeader{
			Name: question.Name, Type: record.typeCode, Class: dnsmessage.ClassINET, TTL: 60,
		}
		switch record.typeCode {
		case dnsmessage.TypeA:
			var address [4]byte
			copy(address[:], record.ip.To4())
			err = builder.AResource(recordHeader, dnsmessage.AResource{A: address})
		case dnsmessage.TypeAAAA:
			var address [16]byte
			copy(address[:], record.ip.To16())
			err = builder.AAAAResource(recordHeader, dnsmessage.AAAAResource{AAAA: address})
		case dnsmessage.TypeSRV:
			target, nameErr := dnsmessage.NewName(record.target)
			if nameErr != nil {
				return nil, nameErr
			}
			err = builder.SRVResource(recordHeader, dnsmessage.SRVResource{
				Priority: 10, Port: record.port, Target: target,
			})
		default:
			continue
		}
		if err != nil {
			return nil, err
		}
	}
	return builder.Finish()
}
