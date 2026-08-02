package swu

// Control-plane tests for the resident IKE dispatcher + TaskManager path. These
// exercise the G1/G2/G3 guarantees directly:
//   G1 — awaitReply retransmits until the reply arrives (TaskManager window).
//   G3 — concurrent requests get their own reply by message ID.
//   G2 — the dispatcher answers server-initiated DPD and reacts to Delete-IKE.

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
)

// pipeIKETransport is a controllable IKE transport: SendIKE records every
// datagram (so tests can observe retransmissions) and ReceiveIKE blocks on a
// channel the test pushes to (so tests control exactly when a reply arrives).
type pipeIKETransport struct {
	sentMu  chanMutex
	sent    [][]byte
	inbound chan []byte
}

type chanMutex struct{ ch chan struct{} }

func newPipeIKETransport() *pipeIKETransport {
	m := chanMutex{ch: make(chan struct{}, 1)}
	m.ch <- struct{}{}
	return &pipeIKETransport{inbound: make(chan []byte, 64), sentMu: m}
}

func (m chanMutex) lock()   { <-m.ch }
func (m chanMutex) unlock() { m.ch <- struct{}{} }

func (p *pipeIKETransport) SendIKE(data []byte) error {
	p.sentMu.lock()
	p.sent = append(p.sent, append([]byte(nil), data...))
	p.sentMu.unlock()
	return nil
}

func (p *pipeIKETransport) ReceiveIKE(ctx context.Context) (swutransport.Packet, error) {
	select {
	case d := <-p.inbound:
		return swutransport.Packet{Data: append([]byte(nil), d...)}, nil
	case <-ctx.Done():
		return swutransport.Packet{}, ctx.Err()
	}
}

func (p *pipeIKETransport) push(data []byte) {
	p.inbound <- append([]byte(nil), data...)
}

func (p *pipeIKETransport) sendCount() int {
	p.sentMu.lock()
	defer p.sentMu.unlock()
	return len(p.sent)
}

// testIKEResponseHeader builds a minimal 28-byte IKE header carrying only the
// fields the dispatcher inspects (response flag + message ID). The dispatcher
// routes on the header without decrypting, so no SK body is needed.
func testIKEResponseHeader(msgID uint32) []byte {
	h := &ikev2.IKEHeader{
		SPIi:         1,
		SPIr:         2,
		NextPayload:  ikev2.PayloadNone,
		Version:      ikev2.VersionIKEv2,
		ExchangeType: ikev2.ExchangeINFORMATIONAL,
		Flags:        ikev2.FlagResponse,
		MessageID:    msgID,
		Length:       28,
	}
	return h.Encode()
}

func TestDispatcherRetransmitsUntilReplyArrives(t *testing.T) {
	// G1: with a fast retry budget, the request is retransmitted several times
	// while no reply is forthcoming, then completes the moment the reply arrives.
	s := NewSession(&Config{
		RetryConfig:    RetryConfig{MaxRetries: 20, InitialTimeout: 15 * time.Millisecond, BackoffFactor: 1.1},
		RetransmitTick: 5 * time.Millisecond,
	}, nil)
	pipe := newPipeIKETransport()
	if err := s.startSessionRuntime(pipe); err != nil {
		t.Fatalf("startSessionRuntime: %v", err)
	}
	defer s.stopSessionRuntime()

	const msgID = 7
	errCh := make(chan error, 1)
	go func() {
		_, err := s.awaitReply(context.Background(), msgID, [][]byte{[]byte("req")})
		errCh <- err
	}()

	// The request is sent, then retransmitted at least twice more before we reply.
	waitForCondition(t, 3*time.Second, func() bool { return pipe.sendCount() >= 3 })
	if got := pipe.sendCount(); got < 3 {
		t.Fatalf("expected at least 3 retransmissions before reply, got %d", got)
	}

	pipe.push(testIKEResponseHeader(msgID))
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("awaitReply returned error after reply: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("awaitReply did not complete after the matching reply arrived")
	}
}

func TestDispatcherRoutesConcurrentRepliesByMessageID(t *testing.T) {
	// G3: two requests are in flight at once; replies arrive in reverse order
	// and each caller must receive its own message ID's reply.
	s := NewSession(&Config{
		RetryConfig:    RetryConfig{MaxRetries: 50, InitialTimeout: 30 * time.Second, BackoffFactor: 1.0},
		RetransmitTick: time.Second,
	}, nil)
	pipe := newPipeIKETransport()
	if err := s.startSessionRuntime(pipe); err != nil {
		t.Fatalf("startSessionRuntime: %v", err)
	}
	defer s.stopSessionRuntime()

	const idA, idB = uint32(100), uint32(101)
	type result struct {
		reply [][]byte
		err   error
	}
	aRes := make(chan result, 1)
	bRes := make(chan result, 1)
	go func() {
		r, err := s.awaitReply(context.Background(), idA, [][]byte{[]byte("a")})
		aRes <- result{r, err}
	}()
	go func() {
		r, err := s.awaitReply(context.Background(), idB, [][]byte{[]byte("b")})
		bRes <- result{r, err}
	}()

	waitForCondition(t, 3*time.Second, func() bool { return pipe.sendCount() >= 2 })

	// Deliver replies in reverse order (B then A).
	pipe.push(testIKEResponseHeader(idB))
	pipe.push(testIKEResponseHeader(idA))

	checkMsgID := func(res result, want uint32) error {
		if res.err != nil {
			return res.err
		}
		if len(res.reply) == 0 {
			return errors.New("empty reply")
		}
		h, err := ikev2.DecodeHeader(res.reply[0])
		if err != nil {
			return err
		}
		if h.MessageID != want {
			return errors.New("message ID mismatch")
		}
		return nil
	}

	select {
	case r := <-aRes:
		if err := checkMsgID(r, idA); err != nil {
			t.Fatalf("caller A: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("caller A did not complete")
	}
	select {
	case r := <-bRes:
		if err := checkMsgID(r, idB); err != nil {
			t.Fatalf("caller B: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("caller B did not complete")
	}
}

// sendServerIKEToClient writes a raw IKE datagram from the "server" UDP conn to
// the client's socket address so the resident dispatcher picks it up.
func sendServerIKEToClient(t *testing.T, serverConn *net.UDPConn, clientPort int, data []byte) {
	t.Helper()
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: clientPort}
	if _, err := serverConn.WriteToUDP(data, addr); err != nil {
		t.Fatalf("WriteToUDP server probe: %v", err)
	}
}

func TestDispatcherAnswersServerDPDProbe(t *testing.T) {
	// G2: an established client must answer a server-initiated DPD probe (empty
	// INFORMATIONAL request) with an empty INFORMATIONAL response.
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	const probeMsgID = uint32(200)
	probe, err := s.buildEncryptedPayloadPacket(ikev2.ExchangeINFORMATIONAL, probeMsgID, ikev2.PayloadSK, 0, 0, false, ikev2.FlagInitiator, nil)
	if err != nil {
		t.Fatalf("build DPD probe: %v", err)
	}
	sendServerIKEToClient(t, serverConn, socket.LocalPort(), probe)

	if err := serverConn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 4096)
	n, _, err := serverConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read DPD response: %v", err)
	}
	resp := buf[:n]
	header, err := ikev2.DecodeHeader(resp)
	if err != nil {
		t.Fatalf("DecodeHeader response: %v", err)
	}
	if header.Flags&ikev2.FlagResponse == 0 {
		t.Fatalf("DPD response missing response flag: %+v", header)
	}
	if header.MessageID != probeMsgID {
		t.Fatalf("DPD response message ID = %d, want %d", header.MessageID, probeMsgID)
	}
	decoded, err := s.decryptEncryptedPacketFrom(resp, false)
	if err != nil {
		t.Fatalf("decrypt DPD response: %v", err)
	}
	if len(decoded.Packet.Payloads) != 0 {
		t.Fatalf("DPD response should be empty, got %d payloads", len(decoded.Packet.Payloads))
	}
}

func TestDispatcherDeleteIKESignalsSessionDown(t *testing.T) {
	// G2: a peer Delete(IKE) tears the session down — the OnSessionDown hook fires.
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	down := make(chan struct{}, 1)
	s.onSessionDown = func() { down <- struct{}{} }

	const delMsgID = uint32(201)
	delPayload := []ikev2.Payload{&ikev2.EncryptedPayloadDelete{ProtocolID: ikev2.ProtocolIKE}}
	req, err := s.buildEncryptedPayloadPacket(ikev2.ExchangeINFORMATIONAL, delMsgID, ikev2.PayloadSK, 0, 0, false, ikev2.FlagInitiator, delPayload)
	if err != nil {
		t.Fatalf("build Delete-IKE: %v", err)
	}
	sendServerIKEToClient(t, serverConn, socket.LocalPort(), req)

	select {
	case <-down:
		// expected
	case <-time.After(3 * time.Second):
		t.Fatal("OnSessionDown was not signalled after peer Delete-IKE")
	}
}

func TestDispatcherAnswersNotifyOnlyInformational(t *testing.T) {
	// RFC 7296 §2.4: an INFORMATIONAL request carrying only notify payloads (e.g.
	// MOBIKE) must still be answered — with an empty INFORMATIONAL response.
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	const reqMsgID = uint32(202)
	notify := []ikev2.Payload{&ikev2.EncryptedPayloadNotify{
		ProtocolID: ikev2.ProtocolIKE,
		NotifyType: ikev2.NotifyUpdateSAAddresses,
	}}
	req, err := s.buildEncryptedPayloadPacket(ikev2.ExchangeINFORMATIONAL, reqMsgID, ikev2.PayloadSK, 0, 0, false, ikev2.FlagInitiator, notify)
	if err != nil {
		t.Fatalf("build INFORMATIONAL notify: %v", err)
	}
	sendServerIKEToClient(t, serverConn, socket.LocalPort(), req)

	if err := serverConn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 4096)
	n, _, err := serverConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read INFORMATIONAL response: %v", err)
	}
	resp := buf[:n]
	header, err := ikev2.DecodeHeader(resp)
	if err != nil {
		t.Fatalf("DecodeHeader response: %v", err)
	}
	if header.Flags&ikev2.FlagResponse == 0 {
		t.Fatalf("INFORMATIONAL response missing response flag: %+v", header)
	}
	if header.MessageID != reqMsgID {
		t.Fatalf("response message ID = %d, want %d", header.MessageID, reqMsgID)
	}
	decoded, err := s.decryptEncryptedPacketFrom(resp, false)
	if err != nil {
		t.Fatalf("decrypt response: %v", err)
	}
	if len(decoded.Packet.Payloads) != 0 {
		t.Fatalf("notify-only INFORMATIONAL should be answered empty, got %d payloads", len(decoded.Packet.Payloads))
	}
}

func TestIncomingAuthLifetimeNotifyUpdatesSession(t *testing.T) {
	s := newEncryptedPacketTestSession()
	lifetime := []byte{0, 0, 0x70, 0x80} // 28800 seconds
	if down := s.handleIncomingNotify(&ikev2.EncryptedPayloadNotify{
		NotifyType: ikev2.NotifyAuthLifetime,
		Data:       lifetime,
	}); down {
		t.Fatal("AUTH_LIFETIME unexpectedly marked the session down")
	}
	if got := s.authLifetimeIntervalSeconds(); got != 28800 {
		t.Fatalf("authLifetime = %d, want 28800", got)
	}
}
