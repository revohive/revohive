package ims

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/ipsec3gpp"
	imsnet "github.com/iniwex5/vowifi-go/internal/netstack"
	"github.com/iniwex5/vowifi-go/internal/siptransport"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	swusim "github.com/iniwex5/vowifi-go/simauth"
)

type integrationServeReadyPacketConn struct {
	net.PacketConn
	ready chan struct{}
	once  sync.Once
}

func newIntegrationServeReadyPacketConn(conn net.PacketConn) *integrationServeReadyPacketConn {
	return &integrationServeReadyPacketConn{PacketConn: conn, ready: make(chan struct{})}
}

func (c *integrationServeReadyPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	c.once.Do(func() { close(c.ready) })
	return c.PacketConn.ReadFrom(buf)
}

func (c *integrationServeReadyPacketConn) Ready() <-chan struct{} {
	return c.ready
}

type integrationObservedListener struct {
	net.Listener
	onAccept func(net.Conn) net.Conn
}

func (l *integrationObservedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.onAccept != nil {
		conn = l.onAccept(conn)
	}
	if conn == nil {
		return nil, errors.New("integration listener rejected connection")
	}
	return conn, nil
}

func waitForIntegrationServeReady(ctx context.Context, ready <-chan struct{}, serveErr <-chan error) error {
	select {
	case <-ready:
		return nil
	case err := <-serveErr:
		if err == nil {
			return errors.New("SIP server stopped before ready")
		}
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

type sipRegisterObservation struct {
	transport string
	source    string
	wire      string
}

func TestServiceRegisterSwitchesUDPToProtectedTCPAndReceivesInboundMESSAGE(t *testing.T) {
	clientEndpoint, serverEndpoint := newSIPMemoryEndpointPair()
	clientIP := net.ParseIP("2001:db8::10")
	serverIP := net.ParseIP("2001:db8::20")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverNetwork, err := imsnet.NewNetwork(ctx, imsnet.Config{Endpoint: serverEndpoint, LocalIPv6: serverIP})
	if err != nil {
		t.Fatalf("NewNetwork server: %v", err)
	}
	defer serverNetwork.Close()
	clientPolicy, serverPolicy := sipTestIPSecPolicies(clientIP, serverIP)
	removeServerPolicy, err := serverNetwork.InstallIPSec3GPP(ctx, serverPolicy)
	if err != nil {
		t.Fatalf("InstallIPSec3GPP server: %v", err)
	}
	defer removeServerPolicy()

	serverUA, err := sipgo.NewUA(
		sipgo.WithUserAgent("pcscf-test"),
		sipgo.WithUserAgentHostname(serverIP.String()),
	)
	if err != nil {
		t.Fatalf("NewUA server: %v", err)
	}
	defer serverUA.Close()
	server, err := sipgo.NewServer(serverUA)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes)
	securityServer := "ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=18878377; spi-s=18878376; port-c=32909; port-s=6000"
	registers := make(chan sipRegisterObservation, 2)
	subscriptions := make(chan sipRegisterObservation, 2)
	clientConnections := make(chan net.Conn, 2)
	rpAcks := make(chan string, 1)
	responseErrors := make(chan error, 2)
	server.OnRegister(func(req *sip.Request, tx sip.ServerTransaction) {
		registers <- sipRegisterObservation{transport: req.Transport(), source: req.Source(), wire: req.String()}
		var res *sip.Response
		if strings.EqualFold(req.Transport(), "udp") {
			res = sip.NewResponseFromRequest(req, sip.StatusUnauthorized, "Unauthorized", nil)
			res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="ims.example", nonce="`+nonce+`", algorithm=AKAv1-MD5`))
			res.AppendHeader(sip.NewHeader("Security-Server", securityServer))
		} else {
			res = sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
			res.AppendHeader(sip.NewHeader("Expires", "600"))
			if via := res.Via(); via != nil && via.Params.Has("keep") {
				via.Params.Add("keep", "1")
			}
		}
		if err := tx.Respond(res); !isCompletedReliableServerResponse(req, err) {
			responseErrors <- fmt.Errorf("REGISTER over %s: %w", req.Transport(), err)
		}
	})
	server.OnMessage(func(req *sip.Request, tx sip.ServerTransaction) {
		if err := tx.Respond(sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)); !isCompletedReliableServerResponse(req, err) {
			responseErrors <- fmt.Errorf("MESSAGE over %s: %w", req.Transport(), err)
			return
		}
		rpAcks <- req.String()
	})
	server.OnSubscribe(func(req *sip.Request, tx sip.ServerTransaction) {
		subscriptions <- sipRegisterObservation{transport: req.Transport(), source: req.Source(), wire: req.String()}
		res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
		res.AppendHeader(sip.NewHeader("Expires", "2695"))
		if err := tx.Respond(res); !isCompletedReliableServerResponse(req, err) {
			responseErrors <- fmt.Errorf("SUBSCRIBE over %s: %w", req.Transport(), err)
		}
	})

	serverUDP, err := serverNetwork.ListenPacket(ctx, "udp6", &net.UDPAddr{IP: serverIP, Port: 5060})
	if err != nil {
		t.Fatalf("server ListenPacket: %v", err)
	}
	defer serverUDP.Close()
	serverUDPErr := make(chan error, 1)
	readyServerUDP := newIntegrationServeReadyPacketConn(serverUDP)
	go func() { serverUDPErr <- server.ServeUDP(readyServerUDP) }()
	if err := waitForIntegrationServeReady(ctx, readyServerUDP.Ready(), serverUDPErr); err != nil {
		t.Fatalf("server UDP ready: %v", err)
	}
	serverTCP, err := serverNetwork.ListenTCP(ctx, &net.TCPAddr{IP: serverIP, Port: 6000})
	if err != nil {
		t.Fatalf("server ListenTCP: %v", err)
	}
	serverTCP = &integrationObservedListener{Listener: serverTCP, onAccept: func(conn net.Conn) net.Conn {
		clientConnections <- conn
		return conn
	}}
	defer serverTCP.Close()
	go func() { _ = server.ServeTCP(serverTCP) }()

	tx, err := siptransport.NewSIPNetworkTransport(siptransport.SIPNetworkTransportConfig{
		UserAgent:           "vowifi-go-test",
		LocalHost:           clientIP.String(),
		LocalPort:           53520,
		RemoteAddr:          net.JoinHostPort(serverIP.String(), "5060"),
		Timeout:             2 * time.Second,
		InnerPacketEndpoint: clientEndpoint,
	})
	if err != nil {
		t.Fatalf("siptransport.NewSIPNetworkTransport: %v", err)
	}
	dispatch := &fakeDispatcher{}
	svc := NewService(Config{
		DeviceID:           "dev-1",
		IMSI:               "001010123456789",
		SMSC:               "+15551239999",
		Dispatch:           dispatch,
		SIPTransport:       tx,
		IPSec3GPPInstaller: tx,
		SIM: &fakeAKAProvider{res: swusim.AKAResult{
			RES: []byte{0x11, 0x22, 0x33, 0x44},
			CK:  bytes.Repeat([]byte{0xa1}, 16),
			IK:  bytes.Repeat([]byte{0xb2}, 16),
		}},
		SIP: SIPMessageConfig{
			Domain:              "ims.example",
			PrivateIdentity:     "001010123456789@ims.example",
			PublicIdentity:      "sip:001010123456789@ims.example",
			LocalHost:           clientIP.String(),
			LocalPort:           53520,
			RemoteAddr:          net.JoinHostPort(serverIP.String(), "5060"),
			Transport:           "udp",
			SecAgreeMode:        "required",
			SecurityClientSPI:   2598682164,
			SecurityClientSPIs:  4014258191,
			SecurityClientPort:  50961,
			SecurityClientPortS: 50366,
			SecurityClientMechanisms: []SecurityMechanism{{
				Alg: "hmac-sha-1-96", EAlg: "aes-cbc", Prot: "esp", Mode: "trans",
			}},
		},
		Now: func() time.Time { return time.Unix(600, 0) },
	})
	tx.SetInboundHandler(sip.MESSAGE, svc.handleInboundMESSAGEFromTransport)
	tx.SetInboundHandler(sip.NOTIFY, svc.handleInboundNOTIFYFromTransport)
	tx.SetInboundTransportHandler(svc.handleInboundTransportState)
	if err := tx.StartInbound(ctx); err != nil {
		t.Fatalf("StartInbound: %v", err)
	}
	defer svc.Close()

	if err := svc.Register(ctx); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !svc.IsRegistered() || !svc.IPSec3GPPInstalled() {
		t.Fatalf("registered=%t ipsec=%t", svc.IsRegistered(), svc.IPSec3GPPInstalled())
	}
	policy := svc.currentSIPKeepalivePolicy()
	if policy.minInterval != 800*time.Millisecond || policy.maxInterval != time.Second {
		t.Fatalf("negotiated keepalive policy=%+v", policy)
	}
	if err := tx.SendCRLFKeepalive(ctx); err != nil {
		t.Fatalf("protected client flow CRLF keepalive: %v", err)
	}
	waitForSMSReady(t, dispatch)
	first := receiveRegisterObservation(t, ctx, registers)
	second := receiveRegisterObservation(t, ctx, registers)
	if !strings.EqualFold(first.transport, "udp") || sourcePort(t, first.source) != 53520 {
		t.Fatalf("initial REGISTER transport=%q source=%q", first.transport, first.source)
	}
	for _, want := range []string{
		"SIP/2.0/UDP [2001:db8::10]:53520",
		"[2001:db8::10]:50366;transport=udp",
		"Security-Client: ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=2598682164; spi-s=4014258191; port-c=50961; port-s=50366",
	} {
		if !strings.Contains(first.wire, want) {
			t.Fatalf("initial REGISTER missing %q:\n%s", want, first.wire)
		}
	}
	if !strings.EqualFold(second.transport, "tcp") || sourcePort(t, second.source) != clientPolicy.FlowC.LocalPort {
		t.Fatalf("authenticated REGISTER transport=%q source=%q", second.transport, second.source)
	}
	for _, want := range []string{
		"SIP/2.0/TCP [2001:db8::10]:53520;branch=",
		";rport;keep",
		"[2001:db8::10]:50366;transport=tcp",
		"Security-Verify: " + securityServer,
	} {
		if !strings.Contains(second.wire, want) {
			t.Fatalf("authenticated REGISTER missing %q:\n%s", want, second.wire)
		}
	}
	if port := sourcePort(t, tx.InboundAddr()); port != clientPolicy.FlowS.LocalPort {
		t.Fatalf("protected inbound addr=%q", tx.InboundAddr())
	}
	select {
	case err := <-responseErrors:
		t.Fatalf("P-CSCF response: %v", err)
	default:
	}
	if err := svc.SubscribeRegistration(ctx); err != nil {
		t.Fatalf("SubscribeRegistration: %v", err)
	}
	var subscription sipRegisterObservation
	select {
	case subscription = <-subscriptions:
	case <-ctx.Done():
		t.Fatalf("SUBSCRIBE observation timeout: %v", ctx.Err())
	}
	if !strings.EqualFold(subscription.transport, "tcp") || sourcePort(t, subscription.source) != clientPolicy.FlowC.LocalPort {
		t.Fatalf("SUBSCRIBE transport=%q source=%q", subscription.transport, subscription.source)
	}
	for _, want := range []string{
		"SUBSCRIBE sip:001010123456789@ims.example SIP/2.0",
		"Route: <sip:[2001:db8::20]:6000;lr>",
		"Event: reg",
		"Accept: application/reginfo+xml",
	} {
		if !strings.Contains(subscription.wire, want) {
			t.Fatalf("SUBSCRIBE missing %q:\n%s", want, subscription.wire)
		}
	}
	var firstClientConn net.Conn
	select {
	case firstClientConn = <-clientConnections:
	case <-ctx.Done():
		t.Fatalf("initial protected client flow timeout: %v", ctx.Err())
	}
	if err := firstClientConn.Close(); err != nil {
		t.Fatalf("close initial protected client flow: %v", err)
	}
	waitForTransportState(t, "protected client flow close", func() bool { return !tx.ClientFlowActive() })
	if err := svc.SubscribeRegistration(ctx); err != nil {
		t.Fatalf("SubscribeRegistration after idle client flow close: %v", err)
	}
	var replacementClientConn net.Conn
	select {
	case replacementClientConn = <-clientConnections:
		if replacementClientConn == firstClientConn {
			t.Fatal("protected client flow was not replaced")
		}
	case <-ctx.Done():
		t.Fatalf("replacement protected client flow timeout: %v", ctx.Err())
	}
	select {
	case subscription = <-subscriptions:
		if sourcePort(t, subscription.source) != clientPolicy.FlowC.LocalPort {
			t.Fatalf("replacement SUBSCRIBE source=%q", subscription.source)
		}
	case <-ctx.Done():
		t.Fatalf("replacement SUBSCRIBE observation timeout: %v", ctx.Err())
	}

	firstReverseConn, err := serverNetwork.DialContext(ctx, "tcp6",
		&net.TCPAddr{IP: serverIP, Port: serverPolicy.FlowS.LocalPort},
		&net.TCPAddr{IP: clientIP, Port: clientPolicy.FlowS.LocalPort},
	)
	if err != nil {
		t.Fatalf("dial protected inbound flow: %v", err)
	}
	deliver := buildDeliverTPDUForTest(t, "+15551230000", "receiver")
	inbound := inboundSMSRequestForTest(buildMTRPDUForTest(t, 0x55, deliver, "+15551239999"), "receiver-call-1")
	inbound.SetTransport("TCP")
	inbound.PrependHeader(&sip.ViaHeader{
		ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "TCP",
		Host: serverIP.String(), Port: serverPolicy.FlowS.LocalPort,
		Params: func() sip.HeaderParams {
			params := sip.NewParams()
			params.Add("branch", "z9hG4bK-protected-inbound")
			return params
		}(),
	})
	if err := firstReverseConn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("reverse SetDeadline: %v", err)
	}
	notify := registrationNOTIFYForTest(t, reginfoXMLForTest(
		`<contact id="other" state="active"><uri>sip:001010123456789@[2001:db8::10]:50366</uri></contact>`,
	))
	if _, err := firstReverseConn.Write([]byte(notify.String())); err != nil {
		t.Fatalf("write protected inbound NOTIFY: %v", err)
	}
	response := make([]byte, 4096)
	n, err := firstReverseConn.Read(response[:1])
	if err != nil {
		t.Fatalf("read protected inbound NOTIFY response: %v", err)
	}
	if n != 1 || response[0] != 'S' {
		t.Fatalf("protected inbound NOTIFY response prefix: %q", response[:n])
	}
	if err := firstReverseConn.Close(); err != nil {
		t.Fatalf("reset first protected inbound peer: %v", err)
	}
	waitForTransportState(t, "server flow close", func() bool { return !tx.ServerFlowActive() })
	if !svc.IsRegistered() || !svc.registrationStateSnapshot().SMSReady || !tx.InboundTransportReady() {
		t.Fatalf("server flow close changed service health: registered=%t sms_ready=%t inbound_ready=%t",
			svc.IsRegistered(), svc.registrationStateSnapshot().SMSReady, tx.InboundTransportReady())
	}
	secondReverseConn, err := serverNetwork.DialContext(ctx, "tcp6",
		&net.TCPAddr{IP: serverIP, Port: serverPolicy.FlowS.LocalPort},
		&net.TCPAddr{IP: clientIP, Port: clientPolicy.FlowS.LocalPort},
	)
	if err != nil {
		t.Fatalf("dial replacement protected inbound flow: %v", err)
	}
	defer secondReverseConn.Close()
	if err := secondReverseConn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("replacement reverse SetDeadline: %v", err)
	}
	if _, err := secondReverseConn.Write([]byte(inbound.String())); err != nil {
		t.Fatalf("write protected inbound MESSAGE: %v", err)
	}
	n, err = secondReverseConn.Read(response)
	if err != nil {
		t.Fatalf("read protected inbound response: %v", err)
	}
	if !strings.Contains(string(response[:n]), "SIP/2.0 200 OK") {
		t.Fatalf("protected inbound response:\n%s", response[:n])
	}
	waitForSMSReceived(t, dispatch, "+15551230000", "receiver")
	select {
	case ack := <-rpAcks:
		if !strings.Contains(ack, "Content-Type: "+smsContentType) {
			t.Fatalf("RP-ACK MESSAGE:\n%s", ack)
		}
	case <-ctx.Done():
		t.Fatalf("RP-ACK timeout: %v", ctx.Err())
	}
	waitForRPAckJobsForTest(t, svc)

	stats := tx.NetworkStats()
	if stats.OutboundPackets == 0 || stats.InboundPackets == 0 || stats.OutboundErrors != 0 || stats.InboundErrors != 0 {
		t.Fatalf("client network stats=%+v", stats)
	}
	if err := replacementClientConn.Close(); err != nil {
		t.Fatalf("close replacement protected client flow: %v", err)
	}
	waitForTransportState(t, "replacement client flow close", func() bool { return !tx.ClientFlowActive() })
	if err := svc.Close(); err != nil {
		t.Fatalf("Close after idle client flow close: %v", err)
	}
	deregister := receiveRegisterObservation(t, ctx, registers)
	if !strings.EqualFold(deregister.transport, "tcp") || sourcePort(t, deregister.source) != clientPolicy.FlowC.LocalPort ||
		!strings.Contains(deregister.wire, "Expires: 0") || !strings.Contains(deregister.wire, ";expires=0") {
		t.Fatalf("deregister after client flow replacement:\n%s", deregister.wire)
	}
}

func isCompletedReliableServerResponse(req *sip.Request, err error) bool {
	if err == nil {
		return true
	}
	// sipgo uses a zero Timer J for reliable transports. It can terminate the
	// server transaction after the final response is written but before Respond
	// reads the FSM error, making successful TCP responses report termination.
	return req != nil && strings.EqualFold(req.Transport(), "tcp") && errors.Is(err, sip.ErrTransactionTerminated)
}

func receiveRegisterObservation(t *testing.T, ctx context.Context, observations <-chan sipRegisterObservation) sipRegisterObservation {
	t.Helper()
	select {
	case observation := <-observations:
		return observation
	case <-ctx.Done():
		t.Fatalf("REGISTER observation timeout: %v", ctx.Err())
		return sipRegisterObservation{}
	}
}

func sourcePort(t *testing.T, raw string) int {
	t.Helper()
	_, port, err := net.SplitHostPort(raw)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", raw, err)
	}
	var parsed int
	if _, err := fmt.Sscan(port, &parsed); err != nil {
		t.Fatalf("parse port %q: %v", port, err)
	}
	return parsed
}

func waitForSMSReceived(t *testing.T, dispatch *fakeDispatcher, sender, content string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, event := range dispatch.snapshot() {
			received, ok := event.(eventhost.SMSReceived)
			if ok && received.Sender == sender && received.Content.DisplayText() == content {
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("SMSReceived not dispatched: %+v", dispatch.snapshot())
}

func waitForSMSReady(t *testing.T, dispatch *fakeDispatcher) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, event := range dispatch.snapshot() {
			if event.Type() == eventhost.EventTypeSMSReady {
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("SMSReady not dispatched after registration and inbound listener readiness: %+v", dispatch.snapshot())
}

func waitForTransportState(t *testing.T, description string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", description)
}

func sipTestIPSecPolicies(clientIP, serverIP net.IP) (ipsec3gpp.Policy, ipsec3gpp.Policy) {
	ck := bytes.Repeat([]byte{0xa1}, 16)
	ik := bytes.Repeat([]byte{0xb2}, 16)
	flow := func(localPort, remotePort int, outboundSPI, inboundSPI uint32) ipsec3gpp.FlowPolicy {
		return ipsec3gpp.FlowPolicy{
			LocalPort: localPort, RemotePort: remotePort,
			OutboundSPI: outboundSPI, InboundSPI: inboundSPI,
			AuthAlg: "hmac-sha-1-96", EncAlg: "aes-cbc",
			CK: append([]byte(nil), ck...), IK: append([]byte(nil), ik...),
		}
	}
	client := ipsec3gpp.Policy{
		LocalIP: clientIP, RemoteIP: serverIP,
		LocalPortC: 50961, LocalPortS: 50366, RemotePortC: 32909, RemotePortS: 6000,
		FlowC:  flow(50961, 6000, 18878376, 2598682164),
		FlowS:  flow(50366, 32909, 18878377, 4014258191),
		Replay: 32,
	}
	server := ipsec3gpp.Policy{
		LocalIP: serverIP, RemoteIP: clientIP,
		LocalPortC: 6000, LocalPortS: 32909, RemotePortC: 50366, RemotePortS: 50961,
		FlowC:  flow(6000, 50961, 2598682164, 18878376),
		FlowS:  flow(32909, 50366, 4014258191, 18878377),
		Replay: 32,
	}
	return client, server
}

type sipMemoryEndpoint struct {
	in   chan []byte
	peer *sipMemoryEndpoint
}

func newSIPMemoryEndpointPair() (*sipMemoryEndpoint, *sipMemoryEndpoint) {
	a := &sipMemoryEndpoint{in: make(chan []byte, 256)}
	b := &sipMemoryEndpoint{in: make(chan []byte, 256)}
	a.peer = b
	b.peer = a
	return a, b
}

func (e *sipMemoryEndpoint) WritePacket(ctx context.Context, packet []byte) error {
	out := append([]byte(nil), packet...)
	select {
	case e.peer.in <- out:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *sipMemoryEndpoint) ReadPacket(ctx context.Context) ([]byte, error) {
	select {
	case packet := <-e.in:
		return append([]byte(nil), packet...), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
