package swu

import (
	"errors"
	"fmt"

	"github.com/iniwex5/vowifi-go/internal/eapaka"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"github.com/iniwex5/vowifi-go/simauth"
	"go.uber.org/zap"
)

// authenticationState owns EAP-AKA credentials and the authentication
// transcript retained across IKE_AUTH rounds.
type authenticationState struct {
	fastReauthCtx *eapaka.FastReauthContext
	responderIDr  *ikev2.EncryptedPayloadID
	akaProvider   simauth.AKAProvider
	eapKeys       eapaka.Keys
	eapKeySet     bool
	eapIdentity   string

	// akaIdentityTranscript is used to answer an optional AT_CHECKCODE.
	akaIdentityTranscript [][]byte
}

func extractEAPPayload(packet *ikev2.IKEPacket) (*eapaka.EAPPacket, error) {
	if packet == nil {
		return nil, nil
	}
	for _, payload := range packet.Payloads {
		eapPayload, ok := payload.(*ikev2.EncryptedPayloadEAP)
		if !ok {
			continue
		}
		return eapaka.Parse(eapPayload.Data)
	}
	return nil, nil
}

func cloneIDPayload(p *ikev2.EncryptedPayloadID) *ikev2.EncryptedPayloadID {
	if p == nil {
		return nil
	}
	return &ikev2.EncryptedPayloadID{
		PayloadType: p.PayloadType,
		IDType:      p.IDType,
		Data:        clone(p.Data),
	}
}

func (s *Session) rememberResponderIDr(idr *ikev2.EncryptedPayloadID) {
	if s == nil || idr == nil || idr.PayloadType != ikev2.PayloadIDr {
		return
	}
	s.mu.Lock()
	s.responderIDr = cloneIDPayload(idr)
	s.mu.Unlock()
}

func (s *Session) rememberResponderIDrFromPacket(packet *ikev2.IKEPacket) {
	if s == nil || packet == nil {
		return
	}
	for _, payload := range packet.Payloads {
		if idr, ok := payload.(*ikev2.EncryptedPayloadID); ok && idr.PayloadType == ikev2.PayloadIDr {
			s.rememberResponderIDr(idr)
			return
		}
	}
}

func (s *Session) cachedResponderIDr() *ikev2.EncryptedPayloadID {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneIDPayload(s.responderIDr)
}

func (s *Session) handleIKEAuthEAPResponse(data []byte) ([]byte, error) {
	packet, err := s.decryptAndParse(data)
	if err != nil {
		return nil, err
	}
	return s.handleParsedIKEAuthEAPPacket(packet)
}

// handleParsedIKEAuthEAPPacket produces the next encrypted IKE_AUTH packet in
// response to a peer EAP request (or, on EAP-Success, the final AUTH packet). It
// is the packet-building view used by direct unit tests; the live handshake uses
// buildIKEAuthEAPPayloads + sendEncryptedWithRetry so the response is
// retransmitted and serialized through the TaskManager.
func (s *Session) handleParsedIKEAuthEAPPacket(packet *ikev2.IKEPacket) ([]byte, error) {
	payloads, err := s.buildIKEAuthEAPPayloads(packet)
	if err != nil {
		return nil, err
	}
	return s.buildEncryptedPacket(ikev2.ExchangeIKE_AUTH, packet.Header.MessageID+1, payloads)
}

// buildIKEAuthEAPPayloads returns the inner payloads for the next IKE_AUTH
// request given a peer EAP request: an EAP-Response, or — on EAP-Success — the
// final AUTH payload. Single source of truth for EAP-round advancement.
func (s *Session) buildIKEAuthEAPPayloads(packet *ikev2.IKEPacket) ([]ikev2.Payload, error) {
	if packet == nil || packet.Header == nil || packet.Header.ExchangeType != ikev2.ExchangeIKE_AUTH {
		return nil, errors.New("unexpected IKE_AUTH EAP packet")
	}
	s.rememberResponderIDrFromPacket(packet)
	eapPacket, err := extractEAPPayload(packet)
	if err != nil {
		return nil, err
	}
	if eapPacket == nil {
		// The responder sent an IKE_AUTH reply with neither AUTH nor EAP — i.e. it
		// rejected the request (typically a Notify error). Log the decrypted
		// payload/notify types so the reject cause is visible in smoke logs.
		if s.logger != nil {
			s.logger.Warn("IKE_AUTH response had no EAP payload; responder rejected the request before EAP",
				zap.Strings("payloads", summarizeIKEAuthResponsePayloads(packet)))
		}
		return nil, errors.New("IKE_AUTH response missing EAP payload")
	}
	if eapPacket.Code == eapaka.CodeSuccess {
		s.logEAPSuccess()
		return s.buildIKEAuthFinalPayloads()
	}
	if eapPacket.Code == eapaka.CodeFailure {
		if s.logger != nil {
			s.logger.Warn("收到 EAP Failure",
				s.swuLogFields(zap.Uint8("eap_identifier", eapPacket.Identifier))...,
			)
		}
		return nil, errors.New("IKE_AUTH EAP authentication failed")
	}
	if eapPacket.Code != eapaka.CodeRequest {
		return nil, fmt.Errorf("unexpected EAP code %d", eapPacket.Code)
	}
	response, err := s.handleEAPPacket(eapPacket)
	if err != nil {
		return nil, err
	}
	return []ikev2.Payload{&ikev2.EncryptedPayloadEAP{Data: response}}, nil
}

func hasPayloadType(packet *ikev2.IKEPacket, payloadType byte) bool {
	if packet == nil {
		return false
	}
	for _, payload := range packet.Payloads {
		if payload != nil && payload.Type() == payloadType {
			return true
		}
	}
	return false
}

// summarizeIKEAuthResponsePayloads returns a human-readable summary of the
// payload types (and, for notifies, the notify message type) in an IKE_AUTH
// response. Used to log the responder's reject reason when the response carries
// neither AUTH nor EAP.
func summarizeIKEAuthResponsePayloads(packet *ikev2.IKEPacket) []string {
	if packet == nil {
		return nil
	}
	var out []string
	for _, p := range packet.Payloads {
		if p == nil {
			continue
		}
		if n, ok := p.(*ikev2.EncryptedPayloadNotify); ok {
			out = append(out, fmt.Sprintf("notify/%d", n.NotifyType))
			continue
		}
		out = append(out, fmt.Sprintf("payload/%d", p.Type()))
	}
	return out
}

func (s *Session) handleEAP(data []byte) ([]byte, error) {
	packet, err := eapaka.Parse(data)
	if err != nil {
		return nil, err
	}
	return s.handleEAPPacket(packet)
}

func (s *Session) handleEAPPacket(packet *eapaka.EAPPacket) ([]byte, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	if packet == nil {
		return nil, errors.New("nil EAP packet")
	}
	if packet.Code == eapaka.CodeSuccess || packet.Code == eapaka.CodeFailure {
		return packet.Encode(), nil
	}
	if packet.Code != eapaka.CodeRequest {
		return nil, fmt.Errorf("unexpected EAP code %d", packet.Code)
	}
	if packet.Type != eapaka.TypeAKA {
		return nil, fmt.Errorf("unsupported EAP method %d", packet.Type)
	}
	switch packet.Subtype {
	case eapaka.SubtypeAKAIdentity:
		return s.handleEAPAKAIdentity(packet)
	case eapaka.SubtypeAKAChallenge:
		return s.handleEAPAKAChallenge(packet)
	case eapaka.SubtypeAKANotification:
		return s.handleEAPAKANotification(packet)
	default:
		return nil, fmt.Errorf("unsupported EAP-AKA subtype %d", packet.Subtype)
	}
}
