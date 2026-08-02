package swu

// This file implements the IKE control plane that the binary's connectOnce
// (0x1322660) drives: a single resident dispatcher goroutine that owns
// ReceiveIKE, a session-scoped TaskManager that serializes and retransmits every
// outgoing encrypted IKE request, and the sendEncryptedWithRetry path
// (0x1335e20) the handshake, rekey, DPD and reauth flows all funnel through.
//
// Doing so closes the three systematic gaps the Phase 3 review flagged:
//   G1 — requests are retransmitted (TaskManager), so a dropped packet no longer
//        hangs the exchange until ctx cancel.
//   G2 — the dispatcher keeps the IKE channel drained after the handshake, so
//        the socket's readLoop never blocks on a full ikePackets buffer (which
//        would also stall inbound ESP) and server-initiated DPD/Delete/rekey get
//        answered.
//   G3 — every request goes through the TaskManager with its own message ID, so
//        concurrent rekey/DPD/reauth timers cannot cross-route responses.

import (
	"context"
	"encoding/binary"
	"errors"
	"time"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"go.uber.org/zap"
	"sync"
)

// controlPlaneState owns the resident IKE reader, request routing and message
// IDs. The dispatcher is the only goroutine that reads from the IKE transport.
type controlPlaneState struct {
	sessionCtx      context.Context
	sessionCancel   context.CancelFunc
	transport       IKETransport
	taskMgr         *TaskManager
	nextMessageID   uint32
	ikeMu           sync.Mutex
	ikeStarted      bool
	ikeControlAlive bool
	lastInboundTime time.Time
	ikeFrags        *ikeFragmentCollector
}

// startSessionRuntime binds the IKE transport and starts the session-scoped
// TaskManager and resident dispatcher. The session context is independent of the
// caller's context so the tunnel survives the Start ctx ending and is only
// cancelled by Close; individual requests still respect the caller's ctx via
// awaitReply. Idempotent: reauth reuses the already-running runtime.
func (s *Session) startSessionRuntime(transport IKETransport) error {
	if s == nil {
		return ErrNotImplemented
	}
	if transport == nil {
		return errors.New("IKE transport unavailable")
	}
	s.mu.Lock()
	if s.sessionCtx == nil {
		s.sessionCtx, s.sessionCancel = context.WithCancel(context.Background())
	}
	s.transport = transport
	ctx := s.sessionCtx
	s.mu.Unlock()
	s.ensureTaskManager(ctx)
	s.ensureIKEDispatcher()
	return nil
}

// stopSessionRuntime tears down the dispatcher and TaskManager. Called by Close
// and on fatal handshake failure.
func (s *Session) stopSessionRuntime() {
	if s == nil {
		return
	}
	s.mu.Lock()
	cancel := s.sessionCancel
	tm := s.taskMgr
	s.taskMgr = nil
	s.transport = nil
	s.mu.Unlock()
	if tm != nil {
		tm.Stop()
	}
	if cancel != nil {
		cancel()
	}
}

// ensureTaskManager lazily creates the session TaskManager bound to the IKE
// transport's SendIKE. It keeps the binary's windowSize 5 and uses the product
// default RetryConfig.
func (s *Session) ensureTaskManager(ctx context.Context) {
	s.mu.RLock()
	if s.taskMgr != nil {
		s.mu.RUnlock()
		return
	}
	transport := s.transport
	s.mu.RUnlock()
	if transport == nil {
		return
	}
	send := func(p []byte) error { return transport.SendIKE(p) }
	cfg := DefaultRetryConfig()
	tick := retransmitTick
	if s.cfg != nil {
		cfg = s.cfg.RetryConfig.normalized()
		if s.cfg.RetransmitTick > 0 {
			tick = s.cfg.RetransmitTick
		}
	}
	tm := newTaskManager(ctx, cfg, 5, send, tick)
	s.mu.Lock()
	if s.taskMgr == nil {
		s.taskMgr = tm
	}
	s.mu.Unlock()
}

// ensureIKEDispatcher starts the resident IKE reader exactly once (binary
// ensureIKEDispatcher 0x130d220: CAS ikeStarted, then go ikeDispatchLoop).
func (s *Session) ensureIKEDispatcher() {
	s.ikeMu.Lock()
	defer s.ikeMu.Unlock()
	if s.ikeStarted {
		return
	}
	s.ikeStarted = true
	go s.ikeDispatchLoop()
}

// ikeDispatchLoop is the single resident reader of the IKE transport. It runs
// for the whole session lifetime (sessionCtx), surviving reauth. Every inbound
// datagram is dispatched by header: responses are routed to the waiting sender
// by message ID (via the TaskManager); unsolicited requests are handled iff the
// IKE control plane is established (ikeControlAlive). Mirrors ikeDispatchLoop
// (0x130d400).
func (s *Session) ikeDispatchLoop() {
	s.mu.RLock()
	ctx := s.sessionCtx
	transport := s.transport
	s.mu.RUnlock()
	if ctx == nil || transport == nil {
		return
	}
	for {
		pkt, err := transport.ReceiveIKE(ctx)
		if err != nil {
			if ctx.Err() == nil {
				s.logger.Warn("SWu outer IKE transport stopped", zap.Error(err))
				s.triggerSessionDown()
			}
			return
		}
		s.handleInboundIKE(pkt.Data)
	}
}

// handleInboundIKE decodes the IKE header and routes the datagram. It records
// lastInboundTime (used by DPD liveness) before dispatch.
func (s *Session) handleInboundIKE(data []byte) {
	if len(data) < ikeHeaderLen {
		return
	}
	now := time.Now()
	s.mu.Lock()
	s.lastInboundTime = now
	s.mu.Unlock()

	header, err := ikev2.DecodeHeader(data)
	if err != nil {
		s.logger.Debug("undecodable IKE header on inbound packet", zap.Error(err))
		return
	}
	if header.Flags&ikev2.FlagResponse != 0 {
		s.routeInboundResponse(header, data)
		return
	}
	s.handleInboundRequest(header, data)
}

// routeInboundResponse delivers a response to the sender waiting on its message
// ID. Fragmented (SKF) responses are reassembled first because the TaskManager
// delivers exactly once per message ID.
func (s *Session) routeInboundResponse(header *ikev2.IKEHeader, data []byte) {
	s.mu.RLock()
	taskMgr := s.taskMgr
	frags := s.ikeFrags
	s.mu.RUnlock()
	if taskMgr == nil {
		return
	}
	if header.NextPayload == ikev2.PayloadSKF && len(data) >= ikeMinSKFHeaderLen {
		fragNum := binary.BigEndian.Uint16(data[32:34])
		fragTotal := binary.BigEndian.Uint16(data[34:36])
		if fragTotal > 1 {
			datagrams, complete := frags.addRecord(header.MessageID, fragNum, fragTotal, data)
			if !complete {
				return
			}
			taskMgr.HandleResponse(header.MessageID, datagrams)
			return
		}
	}
	taskMgr.HandleResponse(header.MessageID, [][]byte{data})
}

// handleInboundRequest processes a server-initiated (unsolicited) IKE request,
// but only once the IKE control plane is established — during the handshake
// (ikeControlAlive false) such a request has no keys to decrypt with and is
// dropped. Mirrors the ikeControlAlive-gated branch of ikeDispatchLoop.
func (s *Session) handleInboundRequest(header *ikev2.IKEHeader, data []byte) {
	s.ikeMu.Lock()
	alive := s.ikeControlAlive
	s.ikeMu.Unlock()
	if !alive {
		return
	}
	switch header.ExchangeType {
	case ikev2.ExchangeINFORMATIONAL:
		if err := s.handleIncomingInformational(header.MessageID, data); err != nil {
			s.logger.Warn("incoming IKE INFORMATIONAL handler error", zap.Error(err))
		}
	case ikev2.ExchangeCREATE_CHILD:
		// Peer-initiated CREATE_CHILD_SA (ePDG-initiated Child-SA rekey). The
		// binary answers this as responder (dispatchCreateChildSA 0x130e400 ->
		// handleIncomingCreateChildSAParsed); we do not yet install a peer-driven
		// rekey — the client's own rekey timer refreshes the SA instead. Warn so a
		// real ePDG doing this is visible. See docs Phase 3 known deviations.
		s.logger.Warn("unhandled peer-initiated CREATE_CHILD_SA (rekey driven by client timer)",
			zap.Uint32("msg_id", header.MessageID))
	default:
		s.logger.Debug("ignoring unsolicited IKE exchange",
			zap.Uint8("exchange", header.ExchangeType))
	}
}

// handleIncomingInformational decrypts a peer INFORMATIONAL request and acts on
// its inner payloads: an empty request is a DPD probe (answer with an empty
// INFORMATIONAL); a Delete(IKE) means the peer closed the SA; a Delete(ESP)
// tears down the matching Child SA. Notify payloads (MOBIKE / Redirect / etc.)
// are acknowledged and logged; Redirect additionally signals session-down.
// Mirrors handleIncomingInformational (0x130e8e0).
func (s *Session) handleIncomingInformational(messageID uint32, data []byte) error {
	packet, err := s.decryptAndParse(data)
	if err != nil {
		return err
	}
	if packet == nil {
		// Fragmented request not yet complete; ACK so the peer stops
		// retransmitting while the remaining fragments arrive.
		return s.sendEncryptedResponse(messageID, nil)
	}
	// Every INFORMATIONAL request gets exactly one response (RFC 7296 §2.4):
	// collect any response payloads (e.g. a Delete-ESP echo) while acting on the
	// inner payloads, then send once — empty for a DPD probe or a notify-only
	// request. Mirrors handleIncomingInformational (0x130e8e0), whose per-payload
	// loop always ends in a terminal (possibly empty) INFORMATIONAL response.
	var respPayloads []ikev2.Payload
	sessionDown := false
	for _, payload := range packet.Payloads {
		switch p := payload.(type) {
		case *ikev2.EncryptedPayloadDelete:
			switch p.ProtocolID {
			case ikev2.ProtocolIKE:
				s.logger.Info("peer requested IKE SA deletion")
				sessionDown = true
			case ikev2.ProtocolESP:
				if echo := s.handlePeerDeleteESP(p); len(echo) > 0 {
					respPayloads = append(respPayloads, &ikev2.EncryptedPayloadDelete{
						ProtocolID: ikev2.ProtocolESP, SPIs: echo,
					})
				}
			}
		case *ikev2.EncryptedPayloadNotify:
			if s.handleIncomingNotify(p) {
				sessionDown = true
			}
		}
	}
	// Answer the request before tearing anything down, so a peer Delete(IKE) or
	// Redirect is still acknowledged (RFC 7296) even though we then signal down.
	if err := s.sendEncryptedResponse(messageID, respPayloads); err != nil {
		return err
	}
	if sessionDown {
		s.triggerSessionDown()
	}
	return nil
}

// handlePeerDeleteESP clears the Child SA whose SPI the peer deleted and returns
// the outbound SPIs to echo back in the Delete-ESP response. For our single
// Child SA we match the deleted SPI against either the inbound or outbound SPI.
func (s *Session) handlePeerDeleteESP(del *ikev2.EncryptedPayloadDelete) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	inSPI := uint32(0)
	if s.childSPIi != 0 {
		inSPI = s.childSPIi
	}
	outSPI := uint32(0)
	if s.childSAOut != nil {
		outSPI = s.childSAOut.SPI
	}
	matched := false
	for _, raw := range del.SPIs {
		if len(raw) != 4 {
			continue
		}
		spi := binary.BigEndian.Uint32(raw)
		if (inSPI != 0 && spi == inSPI) || (outSPI != 0 && spi == outSPI) {
			matched = true
			break
		}
	}
	if !matched {
		return nil
	}
	s.childSAIn = nil
	s.childSAOut = nil
	s.childSPIr = 0
	if outSPI == 0 {
		return nil
	}
	echo := make([]byte, 4)
	binary.BigEndian.PutUint32(echo, outSPI)
	return [][]byte{echo}
}

// handleIncomingNotify acts on a peer INFORMATIONAL notify and reports whether
// it means the session is gone. The caller sends the (empty) INFORMATIONAL
// response, so nothing is acknowledged here. Redirect returns true so the caller
// acks first and then tears down; re-homing to the redirect target (the binary's
// Session.Connect redirect loop) is not implemented — see docs Phase 3 known
// deviations. MOBIKE address updates are logged only; reconnecting the
// userspace transport to the new address is not implemented yet.
func (s *Session) handleIncomingNotify(notify *ikev2.EncryptedPayloadNotify) (sessionDown bool) {
	switch notify.NotifyType {
	case ikev2.NotifyAuthLifetime:
		lifetime, err := authLifetimeSecondsFromNotify(notify)
		if err != nil {
			s.logger.Warn("invalid AUTH_LIFETIME notify", zap.Error(err))
			return false
		}
		if err := s.applyAuthLifetime(lifetime, "informational", true); err != nil {
			s.logger.Warn("failed to rearm SA lifetime timers", zap.Error(err))
			s.triggerSessionDown()
		}
		return false
	case ikev2.NotifyAdditionalIP, ikev2.NotifyUpdateSAAddresses:
		s.logger.Debug("received MOBIKE notify from peer", zap.Uint16("notify", notify.NotifyType))
		return false
	case ikev2.NotifyRedirect:
		s.logger.Info("peer sent IKE redirect", zap.String("target", string(notify.Data)))
		return true
	default:
		s.logger.Debug("ignoring peer INFORMATIONAL notify", zap.Uint16("notify", notify.NotifyType))
		return false
	}
}

// sendEncryptedWithRetry builds an encrypted IKE request (assigning the next
// message ID), enqueues it into the TaskManager for windowed retransmission, and
// blocks until the matching response arrives (routed by the dispatcher), the
// context is cancelled, or retransmissions are exhausted. Mirrors the binary's
// sendEncryptedWithRetry (0x1335e20).
func (s *Session) sendEncryptedWithRetry(ctx context.Context, exchangeType byte, payloads []ikev2.Payload) ([][]byte, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	s.mu.RLock()
	taskMgr := s.taskMgr
	s.mu.RUnlock()
	if taskMgr == nil {
		return nil, errors.New("IKE task manager unavailable")
	}
	msgID := s.nextIKEMessageID()
	packet, err := s.buildEncryptedPacket(exchangeType, msgID, payloads)
	if err != nil {
		return nil, err
	}
	return s.awaitReply(ctx, msgID, [][]byte{packet})
}

// awaitReply enqueues raw datagrams for a message ID and waits for the matching
// reply. On context cancel the pending request is forgotten so retransmission
// stops; on a closed/empty completion the retransmission budget was exhausted.
func (s *Session) awaitReply(ctx context.Context, msgID uint32, packets [][]byte) ([][]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.RLock()
	taskMgr := s.taskMgr
	s.mu.RUnlock()
	if taskMgr == nil {
		return nil, errors.New("IKE task manager unavailable")
	}
	completion := taskMgr.EnqueueRequest(msgID, packets)
	select {
	case reply, ok := <-completion:
		if !ok || len(reply) == 0 {
			return nil, ErrRetransmissionExhausted
		}
		return reply, nil
	case <-ctx.Done():
		taskMgr.Forget(msgID)
		return nil, ctx.Err()
	}
}

// sendEncryptedResponse builds a response (flag set) to a peer request and sends
// it fire-and-forget — it does NOT go through the TaskManager (responses are
// never retransmitted by the originator). Mirrors sendEncryptedResponseWithMsgID
// (0x130e820).
func (s *Session) sendEncryptedResponse(messageID uint32, payloads []ikev2.Payload) error {
	if s == nil {
		return ErrNotImplemented
	}
	s.mu.RLock()
	transport := s.transport
	s.mu.RUnlock()
	if transport == nil {
		return errors.New("IKE transport unavailable")
	}
	packet, err := s.buildEncryptedResponsePacket(ikev2.ExchangeINFORMATIONAL, messageID, payloads)
	if err != nil {
		return err
	}
	return transport.SendIKE(packet)
}

// decryptReply decrypts a dispatcher-delivered reply (one or more raw datagrams
// sharing a message ID). A single datagram goes through decryptAndParse (which
// handles SK and single-fragment SKF); a grouped set is the reassembled raw
// fragments of one SKF response, decrypted and concatenated here.
func (s *Session) decryptReply(reply [][]byte) (*ikev2.IKEPacket, []byte, error) {
	if len(reply) == 0 {
		return nil, nil, errors.New("empty IKE reply")
	}
	if len(reply) == 1 {
		pkt, err := s.decryptAndParse(reply[0])
		return pkt, reply[0], err
	}
	var firstPayload byte
	var haveFirst bool
	var combined []byte
	for _, datagram := range reply {
		decoded, err := s.decryptEncryptedPacket(datagram)
		if err != nil {
			return nil, nil, err
		}
		if decoded.FragmentTotal <= 1 {
			return nil, nil, errors.New("grouped IKE reply contains a non-fragmented datagram")
		}
		if decoded.FragmentNumber == 1 || !haveFirst {
			firstPayload = decoded.FirstPayload
			haveFirst = true
		}
		combined = append(combined, decoded.Plaintext...)
	}
	if !haveFirst {
		return nil, nil, errors.New("fragmented IKE reply missing first fragment")
	}
	payloads, err := ikev2.DecodePayloadChain(firstPayload, combined)
	if err != nil {
		return nil, nil, err
	}
	header, _ := ikev2.DecodeHeader(reply[0])
	return &ikev2.IKEPacket{Header: header, Payloads: payloads}, reply[0], nil
}

// triggerSessionDown signals that the IKE SA is gone (peer Delete-IKE / Redirect
// / DPD exhaustion). If a session-down callback is registered it runs async;
// otherwise the session context is cancelled so Close-time cleanup unblocks.
func (s *Session) triggerSessionDown() {
	s.mu.Lock()
	if s.sessionDownSignaled {
		s.mu.Unlock()
		return
	}
	s.sessionDownSignaled = true
	cb := s.onSessionDown
	cancel := s.sessionCancel
	s.mu.Unlock()
	// A session-down callback may take time to enter runtimehost teardown. Stop
	// every established-phase timer synchronously so no queued DPD/rekey/reauth
	// operation can start against an SA that is already being replaced.
	s.stopEstablishedTimers()
	s.mu.Lock()
	reauthCancel := s.reauthCancel
	s.reauthCancel = nil
	s.mu.Unlock()
	if reauthCancel != nil {
		reauthCancel()
	}
	if cb != nil {
		go cb()
		return
	}
	if cancel != nil {
		cancel()
	}
}

const (
	ikeHeaderLen       = 28
	ikeMinSKFHeaderLen = 36 // IKE header (28) + payload header (4) + SKF frag header (4)
)
