package swu

import (
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
)

func (s *Session) runIKESAInitExchange(ctx context.Context) error {
	for attempts := 0; attempts < maxIKESAInitAttempts; attempts++ {
		initPacket, err := s.buildIKESAInitPacket()
		if err != nil {
			return err
		}
		// IKE_SA_INIT is message ID 0; the dispatcher routes the (plaintext)
		// response back through the TaskManager like any encrypted request.
		reply, err := s.awaitReply(ctx, 0, [][]byte{initPacket})
		if err != nil {
			return err
		}
		if err := s.handleIKESAInitResp(reply[0]); err != nil {
			// Cookie challenge and INVALID_KE_PAYLOAD are recoverable: the handler
			// stashed the cookie / responder DH group, so rebuild and retry.
			if negotiationErr, ok := err.(*NegotiationError); ok && negotiationErr.Retryable {
				continue
			}
			return err
		}
		return nil
	}
	return &NegotiationError{Reason: "IKE_SA_INIT retry limit exceeded"}
}

func (s *Session) handleIKESAInitResp(resp []byte) error {
	if s == nil {
		return ErrNotImplemented
	}
	s.mu.Lock()
	s.respMsgBuffer = clone(resp)
	s.mu.Unlock()

	packet, err := ikev2.DecodePacket(resp)
	if err != nil {
		return err
	}
	if packet.Header == nil || packet.Header.ExchangeType != ikev2.ExchangeIKE_SA_INIT {
		return &NegotiationError{Reason: "unexpected IKE_SA_INIT response exchange"}
	}
	if packet.Header.SPIi != s.spii {
		return &NegotiationError{Reason: "IKE_SA_INIT response SPIi mismatch"}
	}

	var sa *ikev2.EncryptedPayloadSA
	var ke *ikev2.EncryptedPayloadKE
	var nonce *ikev2.EncryptedPayloadNonce
	var natSource, natDestination []byte
	for _, payload := range packet.Payloads {
		switch p := payload.(type) {
		case *ikev2.EncryptedPayloadSA:
			sa = p
		case *ikev2.EncryptedPayloadKE:
			ke = p
		case *ikev2.EncryptedPayloadNonce:
			nonce = p
		case *ikev2.EncryptedPayloadNotify:
			switch p.NotifyType {
			case ikev2.NotifyCookie:
				s.mu.Lock()
				s.cookie = clone(p.Data)
				s.sendCookie = len(p.Data) > 0
				s.mu.Unlock()
				return &NegotiationError{Reason: "IKE_SA_INIT cookie requested", Retryable: true}
			case ikev2.NotifyInvalidKEPayload:
				if len(p.Data) < 2 {
					return &NegotiationError{Reason: "IKE_SA_INIT INVALID_KE_PAYLOAD missing group"}
				}
				group := binary.BigEndian.Uint16(p.Data[:2])
				s.logInvalidKEPayloadRetry(group)
				s.mu.Lock()
				s.forcedDHGroup = group
				s.dh = nil // regenerate the KE for the responder's group on retry
				s.mu.Unlock()
				return &NegotiationError{
					Reason:    fmt.Sprintf("IKE_SA_INIT INVALID_KE_PAYLOAD; retrying with group %d", group),
					Retryable: true,
				}
			case ikev2.NotifyNATDetectionSourceIP:
				natSource = clone(p.Data)
			case ikev2.NotifyNATDetectionDestinationIP:
				natDestination = clone(p.Data)
			}
		}
	}
	if sa == nil {
		return &NegotiationError{Reason: "IKE_SA_INIT response missing SA"}
	}
	if ke == nil {
		return &NegotiationError{Reason: "IKE_SA_INIT response missing KE"}
	}
	if nonce == nil || len(nonce.Data) == 0 {
		return &NegotiationError{Reason: "IKE_SA_INIT response missing nonce"}
	}
	if err := s.applySelectedIKEProposal(sa); err != nil {
		return err
	}
	s.mu.Lock()
	if s.dh == nil {
		s.mu.Unlock()
		return errors.New("ike diffie-hellman state unavailable")
	}
	if s.dh.Group != 0 && ke.Group != 0 && s.dh.Group != ke.Group {
		s.mu.Unlock()
		return &NegotiationError{Reason: fmt.Sprintf("invalid KE group %d", ke.Group)}
	}
	s.spir = packet.Header.SPIr
	s.nr = clone(nonce.Data)
	dh := s.dh
	s.mu.Unlock()
	if _, err := dh.ComputeSharedSecret(ke.Data); err != nil {
		return fmt.Errorf("compute IKE DH: %w", err)
	}
	s.applyNATDetection(packet.Header.SPIr, natSource, natDestination)
	if err := s.GenerateIKESAKeys(nonce.Data); err != nil {
		return err
	}
	// IKE_SA_INIT consumes message ID 0. The first IKE_AUTH request on the
	// initial SA therefore starts at 1; unlike a rekeyed SA, zero is not the next
	// outbound request ID here.
	s.mu.Lock()
	s.nextMessageID = 1
	s.mu.Unlock()
	return nil
}

func (s *Session) applyNATDetection(spir uint64, peerSourceHash, peerDestinationHash []byte) {
	if s == nil || (len(peerSourceHash) == 0 && len(peerDestinationHash) == 0) {
		return
	}
	localIP, localPort, remoteIP, remotePort := s.natDetectionAddrs()
	natDetected := false
	if len(peerSourceHash) > 0 {
		if remoteIP == nil || !hmac.Equal(peerSourceHash, ikev2.CalculateNATDetectionHash(s.spii, spir, remoteIP, remotePort)) {
			natDetected = true
		}
	}
	if len(peerDestinationHash) > 0 {
		if localIP == nil || !hmac.Equal(peerDestinationHash, ikev2.CalculateNATDetectionHash(s.spii, spir, localIP, localPort)) {
			natDetected = true
		}
	}
	if !natDetected {
		return
	}
	s.mu.Lock()
	s.natDetected = true
	socket := s.socket
	s.mu.Unlock()
	if socket != nil {
		socket.SetRemotePort(4500)
	}
	if s.logger != nil {
		s.logger.Debug("IKE NAT detected; switching IKE transport to UDP/4500")
	}
}

func (s *Session) buildIKESAInitPacket() ([]byte, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	// NAT-D hashes cover the resolved ePDG address and the bound/probed local
	// address (binary buildIKESAInitPacket 0x134eac0). Computed before s.mu
	// because the source-IP route probe may block briefly on first build.
	localIP, localPort, remoteIP, remotePort := s.natDetectionAddrs()

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ni) == 0 {
		ni, err := ikev2.RandomBytes(32)
		if err != nil {
			return nil, fmt.Errorf("generate IKE initiator nonce: %w", err)
		}
		s.ni = ni
	}
	group := s.cfg.DHGroup
	if s.forcedDHGroup != 0 {
		group = s.forcedDHGroup // responder-requested group after INVALID_KE_PAYLOAD
	}
	if group == 0 {
		group = ikev2.DH_MODP2048
	}
	if s.dh == nil || s.dh.Group != group {
		dh, err := ikev2.NewDiffieHellman(group)
		if err != nil {
			return nil, err
		}
		if err := dh.GenerateKey(); err != nil {
			return nil, err
		}
		s.dh = dh
	}
	proposals := s.cfg.IKEProposals
	if len(proposals) == 0 {
		proposals = DefaultIKEProposals
	}
	saPayload, err := ikev2.CreateMultiProposalIKE(proposals...)
	if err != nil {
		return nil, err
	}
	s.logIKESAInitProposalProfile(0, proposals, saPayload, remoteIP, remotePort)
	// Payload order mirrors the binary: [Cookie?] SA KE Nonce NAT-D-src NAT-D-dest
	// Fragmentation. The two NAT-D notifies are always present in production
	// (the socket supplies resolved addresses); dest is no longer gated on the
	// FQDN parsing to an IP. Fragmentation (16430) is unconditional, ProtocolID=0.
	payloads := make([]ikev2.Payload, 0, 7)
	if s.sendCookie && len(s.cookie) > 0 {
		payloads = append(payloads, &ikev2.EncryptedPayloadNotify{ProtocolID: ikev2.ProtocolIKE, NotifyType: ikev2.NotifyCookie, Data: clone(s.cookie)})
	}
	payloads = append(payloads,
		saPayload,
		&ikev2.EncryptedPayloadKE{Group: group, Data: s.dh.PublicKeyBytes()},
		&ikev2.EncryptedPayloadNonce{Data: clone(s.ni)},
	)
	if localIP != nil {
		payloads = append(payloads, ikev2.CreateNATDetectionNotify(s.spii, 0, localIP, localPort, true))
	}
	if remoteIP != nil {
		payloads = append(payloads, ikev2.CreateNATDetectionNotify(s.spii, 0, remoteIP, remotePort, false))
	}
	payloads = append(payloads, &ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyFragmentationSupported})
	packet := &ikev2.IKEPacket{
		Header: &ikev2.IKEHeader{
			SPIi:         s.spii,
			SPIr:         0,
			Version:      ikev2.VersionIKEv2,
			ExchangeType: ikev2.ExchangeIKE_SA_INIT,
			Flags:        ikev2.FlagInitiator,
			MessageID:    0,
		},
		Payloads: payloads,
	}
	encoded, err := packet.Encode()
	if err != nil {
		return nil, err
	}
	s.msgBuffer = clone(encoded)
	return encoded, nil
}
