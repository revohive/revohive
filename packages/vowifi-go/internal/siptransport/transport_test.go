package siptransport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/ipsec3gpp"
	imsnet "github.com/iniwex5/vowifi-go/internal/netstack"
	"github.com/iniwex5/vowifi-go/internal/sipkit"
	"go.uber.org/zap"
)

func TestSIPNetworkTransportRejectsIncompleteConfiguration(t *testing.T) {
	endpoint, _ := newSIPMemoryEndpointPair()
	tests := []struct {
		name string
		cfg  SIPNetworkTransportConfig
	}{
		{
			name: "missing endpoint",
			cfg: SIPNetworkTransportConfig{
				LocalHost: "192.0.2.10", LocalPort: 53520, RemoteAddr: "198.51.100.20:5060",
			},
		},
		{
			name: "missing user agent",
			cfg: SIPNetworkTransportConfig{
				InnerPacketEndpoint: endpoint, LocalHost: "192.0.2.10", LocalPort: 53520, RemoteAddr: "198.51.100.20:5060",
			},
		},
		{
			name: "missing local IP",
			cfg: SIPNetworkTransportConfig{
				UserAgent: "test", InnerPacketEndpoint: endpoint, LocalPort: 53520, RemoteAddr: "198.51.100.20:5060",
			},
		},
		{
			name: "missing local port",
			cfg: SIPNetworkTransportConfig{
				UserAgent: "test", InnerPacketEndpoint: endpoint, LocalHost: "192.0.2.10", RemoteAddr: "198.51.100.20:5060",
			},
		},
		{
			name: "missing remote port",
			cfg: SIPNetworkTransportConfig{
				UserAgent: "test", InnerPacketEndpoint: endpoint, LocalHost: "192.0.2.10", LocalPort: 53520, RemoteAddr: "198.51.100.20",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tx, err := NewSIPNetworkTransport(tc.cfg); err == nil {
				_ = tx.Close()
				t.Fatal("NewSIPNetworkTransport unexpectedly succeeded")
			}
		})
	}
}

func TestSIPNetworkTransportProtectedTCPConnectTimeout(t *testing.T) {
	tests := []struct {
		name       string
		configured time.Duration
		want       time.Duration
	}{
		{name: "default", want: 5 * time.Second},
		{name: "explicit", configured: 3 * time.Second, want: 3 * time.Second},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			endpoint, _ := newSIPMemoryEndpointPair()
			tx, err := NewSIPNetworkTransport(SIPNetworkTransportConfig{
				UserAgent:                  "timeout-test",
				LocalHost:                  "2001:db8::10",
				LocalPort:                  53520,
				RemoteAddr:                 "[2001:db8::20]:5060",
				ProtectedTCPConnectTimeout: tc.configured,
				InnerPacketEndpoint:        endpoint,
			})
			if err != nil {
				t.Fatalf("NewSIPNetworkTransport: %v", err)
			}
			defer tx.Close()
			if tx.protectedTCPConnectTimeout != tc.want {
				t.Fatalf("protected TCP connect timeout = %s, want %s", tx.protectedTCPConnectTimeout, tc.want)
			}
		})
	}
}

func TestInstallIPSec3GPPAllowsTCPHandshakePastServeReadinessTimeout(t *testing.T) {
	clientEndpoint, serverEndpoint := newSIPMemoryEndpointPair()
	delayedClientEndpoint := &delayedFirstWriteEndpoint{
		PacketEndpoint: clientEndpoint,
		delay:          1200 * time.Millisecond,
	}
	clientIP := net.ParseIP("2001:db8::10")
	serverIP := net.ParseIP("2001:db8::20")
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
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
	listener, err := serverNetwork.ListenTCP(ctx, &net.TCPAddr{IP: serverIP, Port: serverPolicy.FlowC.LocalPort})
	if err != nil {
		t.Fatalf("server ListenTCP: %v", err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	tx, err := NewSIPNetworkTransport(SIPNetworkTransportConfig{
		UserAgent:                  "delayed-connect-test",
		LocalHost:                  clientIP.String(),
		LocalPort:                  53520,
		RemoteAddr:                 net.JoinHostPort(serverIP.String(), "5060"),
		ProtectedTCPConnectTimeout: 3 * time.Second,
		InnerPacketEndpoint:        delayedClientEndpoint,
	})
	if err != nil {
		t.Fatalf("NewSIPNetworkTransport: %v", err)
	}
	defer tx.Close()
	if err := tx.StartInbound(ctx); err != nil {
		t.Fatalf("StartInbound: %v", err)
	}
	startedAt := time.Now()
	cleanup, err := tx.InstallIPSec3GPP(ctx, clientPolicy)
	if err != nil {
		t.Fatalf("InstallIPSec3GPP after delayed TCP SYN: %v", err)
	}
	defer cleanup()
	if elapsed := time.Since(startedAt); elapsed < sipServeReadyTimeout {
		t.Fatalf("protected TCP setup completed in %s; test did not cross the %s serve-readiness boundary", elapsed, sipServeReadyTimeout)
	}
	select {
	case conn := <-accepted:
		defer conn.Close()
	case err := <-acceptErr:
		t.Fatalf("server Accept: %v", err)
	case <-ctx.Done():
		t.Fatalf("server did not accept delayed protected TCP flow: %v", ctx.Err())
	}
}

func TestServerFlowCloseKeepsInboundTransportReady(t *testing.T) {
	tx := &SIPNetworkTransport{
		logger:                zap.NewNop(),
		installed:             true,
		inboundTransportReady: true,
	}
	type flowEvent struct {
		ready bool
		err   error
	}
	events := make(chan flowEvent, 2)
	tx.SetInboundTransportHandler(func(ready bool, err error) {
		events <- flowEvent{ready: ready, err: err}
	})
	select {
	case event := <-events:
		if !event.ready || event.err != nil {
			t.Fatalf("initial listener event=%+v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("listener readiness was not published")
	}
	local, remote := net.Pipe()
	conn := tx.observeServerFlow(local)
	defer conn.Close()

	if !tx.ServerFlowActive() || !tx.InboundTransportReady() {
		t.Fatalf("active=%t inbound_ready=%t", tx.ServerFlowActive(), tx.InboundTransportReady())
	}
	select {
	case event := <-events:
		t.Fatalf("accepted flow changed listener health: %+v", event)
	default:
	}
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := conn.Read(buf)
		readDone <- err
	}()
	if err := remote.Close(); err != nil {
		t.Fatalf("remote Close: %v", err)
	}
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("server flow read unexpectedly succeeded after peer close")
		}
	case <-time.After(time.Second):
		t.Fatal("server flow read did not observe peer close")
	}
	if tx.ServerFlowActive() || !tx.InboundTransportReady() {
		t.Fatalf("active=%t inbound_ready=%t after peer close", tx.ServerFlowActive(), tx.InboundTransportReady())
	}
	select {
	case event := <-events:
		t.Fatalf("closed flow changed listener health: %+v", event)
	default:
	}
}

func TestSingleConnListenerSignalsReadyAfterConnectionRegistration(t *testing.T) {
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close() })
	listener := newSingleConnListener(local)
	accepted, err := listener.Accept()
	if err != nil || accepted != local {
		t.Fatalf("first Accept() = %v, %v", accepted, err)
	}
	select {
	case <-listener.Ready():
		t.Fatal("listener became ready before the serving loop registered the connection")
	default:
	}
	secondAccept := make(chan error, 1)
	go func() {
		_, err := listener.Accept()
		secondAccept <- err
	}()
	select {
	case <-listener.Ready():
	case <-time.After(time.Second):
		t.Fatal("listener did not publish registration readiness")
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	select {
	case err := <-secondAccept:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("second Accept() error = %v, want net.ErrClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("second Accept() did not stop after Close")
	}
}

func TestSIPNetworkTransportClassifiesPreflightFailureAsNotSent(t *testing.T) {
	tx := &SIPNetworkTransport{}
	req := sip.NewRequest(sip.MESSAGE, sip.Uri{Scheme: "sip", Host: "ims.example"})
	if _, err := tx.Do(context.Background(), req); !errors.Is(err, ErrSIPRequestNotSent) || !errors.Is(err, ErrNoSIPTransport) {
		t.Fatalf("Do error=%v want ErrSIPRequestNotSent and ErrNoSIPTransport", err)
	}
}

func TestOuterCounterDelta(t *testing.T) {
	if got, ok := outerCounterDelta(
		map[string]any{"sent_esp": uint64(10)},
		map[string]any{"sent_esp": uint64(13)},
		"sent_esp",
	); !ok || got != 3 {
		t.Fatalf("outerCounterDelta=%d, %v want 3, true", got, ok)
	}
	if _, ok := outerCounterDelta(nil, map[string]any{"sent_esp": uint64(3)}, "sent_esp"); ok {
		t.Fatal("outerCounterDelta reported a delta without a baseline")
	}
}

func TestInboundListenerFailurePublishesHealthFailure(t *testing.T) {
	tx := &SIPNetworkTransport{
		logger:                zap.NewNop(),
		installed:             true,
		inboundTransportReady: true,
	}
	type healthEvent struct {
		ready bool
		err   error
	}
	events := make(chan healthEvent, 2)
	tx.SetInboundTransportHandler(func(ready bool, err error) {
		events <- healthEvent{ready: ready, err: err}
	})
	<-events
	wantErr := errors.New("listener failed")
	errorsCh := make(chan error, 1)
	errorsCh <- wantErr
	close(errorsCh)
	tx.monitorInboundListener(errorsCh)
	select {
	case event := <-events:
		if event.ready || !errors.Is(event.err, wantErr) {
			t.Fatalf("listener failure event=%+v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("listener failure was not published")
	}
	if tx.InboundTransportReady() {
		t.Fatal("listener remained ready after serve failure")
	}
}

func TestSIPNetworkTransportStagesRekeyWithoutMovingOrdinaryTraffic(t *testing.T) {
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
	oldClientPolicy, oldServerPolicy := sipTestIPSecPolicies(clientIP, serverIP)
	newClientPolicy, newServerPolicy := sipTestRekeyIPSecPolicies(clientIP, serverIP)
	removeOldServer, err := serverNetwork.InstallIPSec3GPP(ctx, oldServerPolicy)
	if err != nil {
		t.Fatalf("Install old server policy: %v", err)
	}
	defer removeOldServer()
	removeNewServer, err := serverNetwork.InstallIPSec3GPP(ctx, newServerPolicy)
	if err != nil {
		t.Fatalf("Install new server policy: %v", err)
	}
	defer removeNewServer()

	serverUA, err := sipgo.NewUA(sipgo.WithUserAgent("pcscf-rekey-test"), sipgo.WithUserAgentHostname(serverIP.String()))
	if err != nil {
		t.Fatalf("NewUA server: %v", err)
	}
	defer serverUA.Close()
	server, err := sipgo.NewServer(serverUA)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	sources := make(chan int, 3)
	server.OnRegister(func(req *sip.Request, tx sip.ServerTransaction) {
		sources <- sourcePort(t, req.Source())
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil))
	})
	serverTCP, err := serverNetwork.ListenTCP(ctx, &net.TCPAddr{IP: serverIP, Port: oldServerPolicy.FlowC.LocalPort})
	if err != nil {
		t.Fatalf("server ListenTCP: %v", err)
	}
	defer serverTCP.Close()
	go func() { _ = server.ServeTCP(serverTCP) }()

	tx, err := NewSIPNetworkTransport(SIPNetworkTransportConfig{
		UserAgent: "vowifi-go-rekey-test", LocalHost: clientIP.String(), LocalPort: 53520,
		RemoteAddr: net.JoinHostPort(serverIP.String(), "5060"), Timeout: 2 * time.Second,
		InnerPacketEndpoint: clientEndpoint,
	})
	if err != nil {
		t.Fatalf("NewSIPNetworkTransport: %v", err)
	}
	if err := tx.StartInbound(ctx); err != nil {
		t.Fatalf("StartInbound: %v", err)
	}
	cleanup, err := tx.InstallIPSec3GPP(ctx, oldClientPolicy)
	if err != nil {
		t.Fatalf("Install old client policy: %v", err)
	}
	defer cleanup()
	defer tx.Close()

	rekeyHandle, err := tx.BeginIPSec3GPPRekey(ctx, newClientPolicy)
	if err != nil {
		t.Fatalf("BeginIPSec3GPPRekey: %v", err)
	}
	oldRequest := rekeyTestREGISTER(t, clientIP, 1)
	if _, err := tx.Do(ctx, oldRequest); err != nil {
		t.Fatalf("ordinary request on old generation: %v", err)
	}
	newRequest := rekeyTestREGISTER(t, clientIP, 2)
	if _, err := rekeyHandle.Do(ctx, newRequest); err != nil {
		t.Fatalf("authentication request on staged generation: %v", err)
	}
	if err := rekeyHandle.Commit(); err != nil {
		t.Fatalf("Commit rekey: %v", err)
	}
	activeRequest := rekeyTestREGISTER(t, clientIP, 3)
	if _, err := tx.Do(ctx, activeRequest); err != nil {
		t.Fatalf("ordinary request on committed generation: %v", err)
	}
	for index, want := range []int{oldClientPolicy.LocalPortC, newClientPolicy.LocalPortC, newClientPolicy.LocalPortC} {
		select {
		case got := <-sources:
			if got != want {
				t.Fatalf("request %d source port=%d want %d", index+1, got, want)
			}
		case <-ctx.Done():
			t.Fatalf("request %d observation timeout: %v", index+1, ctx.Err())
		}
	}
	if port := sourcePort(t, tx.InboundAddr()); port != oldClientPolicy.LocalPortS {
		t.Fatalf("rekey changed protected server listener to %d", port)
	}
}

func rekeyTestREGISTER(t *testing.T, localIP net.IP, cseq uint32) *sip.Request {
	t.Helper()
	req, err := sipkit.BuildIMSRequest(sipkit.IMSRequestConfig{
		Method:     sip.REGISTER,
		RequestURI: sipkit.SIPURI("", "ims.example"),
		From:       sipkit.SIPURI("001010123456789", "ims.example"),
		To:         sipkit.SIPURI("001010123456789", "ims.example"),
		Contact:    sipkit.SIPURI("001010123456789", localIP.String()),
		CallID:     "rekey-test@" + localIP.String(),
		FromTag:    "rekey-test",
		CSeq:       cseq,
		LocalHost:  localIP.String(),
		LocalPort:  53520,
		Transport:  "tcp",
	})
	if err != nil {
		t.Fatalf("BuildIMSRequest: %v", err)
	}
	return req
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

func sipTestRekeyIPSecPolicies(clientIP, serverIP net.IP) (ipsec3gpp.Policy, ipsec3gpp.Policy) {
	client, server := sipTestIPSecPolicies(clientIP, serverIP)
	client.LocalPortC = 50962
	client.RemotePortC = 32910
	client.FlowC.LocalPort = 50962
	client.FlowC.OutboundSPI = 28878376
	client.FlowC.InboundSPI = 3598682164
	client.FlowS.RemotePort = 32910
	client.FlowS.OutboundSPI = 28878377
	client.FlowS.InboundSPI = 3014258191
	server.LocalPortS = 32910
	server.RemotePortS = 50962
	server.FlowC.RemotePort = 50962
	server.FlowC.OutboundSPI = 3598682164
	server.FlowC.InboundSPI = 28878376
	server.FlowS.LocalPort = 32910
	server.FlowS.OutboundSPI = 3014258191
	server.FlowS.InboundSPI = 28878377
	return client, server
}

type sipMemoryEndpoint struct {
	in   chan []byte
	peer *sipMemoryEndpoint
}

type delayedFirstWriteEndpoint struct {
	imsnet.PacketEndpoint
	delay   time.Duration
	delayed bool
}

func (e *delayedFirstWriteEndpoint) WritePacket(ctx context.Context, packet []byte) error {
	if !e.delayed {
		e.delayed = true
		timer := time.NewTimer(e.delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return ctx.Err()
		}
	}
	return e.PacketEndpoint.WritePacket(ctx, packet)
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
