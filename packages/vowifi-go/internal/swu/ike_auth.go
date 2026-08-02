package swu

import (
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"net"
	"strings"
)

func (s *Session) buildIKEAuthInitPacket() ([]byte, error) {
	payloads, err := s.buildIKEAuthInitPayloads()
	if err != nil {
		return nil, err
	}
	return s.buildEncryptedPacket(ikev2.ExchangeIKE_AUTH, 1, payloads)
}

func (s *Session) buildIKEAuthInitPayloads() ([]ikev2.Payload, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	identity := s.currentEAPIdentity()
	if identity == "" {
		return nil, errors.New("IKE_AUTH identity unavailable")
	}
	cp := s.buildCPRequestPayload()
	spi := s.ensureChildSPIi()
	proposals := s.cfg.ESPProposals
	if len(proposals) == 0 {
		proposals = DefaultESPProposals
	}
	sa, err := buildESPProposalsWithSPI(spi, proposals)
	if err != nil {
		return nil, err
	}
	selectors := buildTrafficSelectorsForIPStack(s.configuredIPStack())
	// IDr = the configured APN as FQDN; the ePDG uses it to select the PDN. Many
	// ePDGs reject an IKE_AUTH request that omits IDr (binary buildIKEAuthInit-
	// Payloads 0x133b360 places it at index 1, IDType FQDN). VoWiFi IMS APN.
	apn := strings.TrimSpace(s.cfg.APN)
	if apn == "" {
		apn = "ims"
	}
	return []ikev2.Payload{
		&ikev2.EncryptedPayloadID{PayloadType: ikev2.PayloadIDi, IDType: ikev2.IDTypeRFC822Addr, Data: []byte(identity)},
		&ikev2.EncryptedPayloadID{PayloadType: ikev2.PayloadIDr, IDType: ikev2.IDTypeFQDN, Data: []byte(apn)},
		cp,
		sa,
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSi, Selectors: cloneTrafficSelectors(selectors)},
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSr, Selectors: cloneTrafficSelectors(selectors)},
		// Status notifies mirror the binary's IKE_AUTH set (all ProtocolID 0 except
		// EAP_ONLY which is ProtocolID 1, all empty data).
		&ikev2.EncryptedPayloadNotify{ProtocolID: ikev2.ProtocolIKE, NotifyType: ikev2.NotifyEAPOnlyAuthentication},
		&ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyMOBIKESupported},
		&ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyVendorStatus16410},
		&ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyInitialContact},
	}, nil
}

func (s *Session) buildCPRequestPayload() *ikev2.EncryptedPayloadCP {
	return &ikev2.EncryptedPayloadCP{
		ConfigType: ikev2.CP_CFG_REQUEST,
		Attributes: cpRequestAttributesForIPStack(s.configuredIPStack()),
	}
}

func (s *Session) configuredIPStack() string {
	if s == nil || s.cfg == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(s.cfg.IPStack))
}

func (s *Session) ensureChildSPIi() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.childSPIi == 0 {
		s.childSPIi = randomUint32()
	}
	return s.childSPIi
}

func buildESPProposalsWithSPI(spi uint32, proposals []string) (*ikev2.EncryptedPayloadSA, error) {
	if spi == 0 {
		return nil, errors.New("ESP initiator SPI unavailable")
	}
	sa := ikev2.CreateMultiProposalESP(proposals...)
	if sa == nil || len(sa.Proposals) == 0 {
		return nil, errors.New("ESP proposals unavailable")
	}
	var spiBytes [4]byte
	binary.BigEndian.PutUint32(spiBytes[:], spi)
	for i := range sa.Proposals {
		sa.Proposals[i].SPI = clone(spiBytes[:])
	}
	return sa, nil
}

func buildIKEProposalsWithSPI(spi uint64, proposals []string) (*ikev2.EncryptedPayloadSA, error) {
	if spi == 0 {
		return nil, errors.New("IKE initiator SPI unavailable")
	}
	sa, err := ikev2.CreateMultiProposalIKE(proposals...)
	if err != nil {
		return nil, err
	}
	if sa == nil || len(sa.Proposals) == 0 {
		return nil, errors.New("IKE proposals unavailable")
	}
	var spiBytes [8]byte
	binary.BigEndian.PutUint64(spiBytes[:], spi)
	for i := range sa.Proposals {
		sa.Proposals[i].SPI = clone(spiBytes[:])
	}
	return sa, nil
}

const (
	cpAttrInternalIPv4PCSCF uint16 = 20
	cpAttrInternalIPv6PCSCF uint16 = 21
	cpAttr3GPPIPv6Prefix    uint16 = 16390
)

func cpRequestAttributesForIPStack(ipStack string) []ikev2.CPAttribute {
	ipStack = strings.ToLower(strings.TrimSpace(ipStack))
	ipv4Attrs := []ikev2.CPAttribute{
		{Type: ikev2.CPAttrInternalIPv4Address},
		{Type: ikev2.CPAttrInternalIPv4DNS},
		{Type: cpAttrInternalIPv4PCSCF},
	}
	ipv6Prefix := make([]byte, 17)
	ipv6Prefix[16] = 64
	ipv6Attrs := []ikev2.CPAttribute{
		{Type: ikev2.CPAttrInternalIPv6Address, Value: ipv6Prefix},
		{Type: ikev2.CPAttrInternalIPv6DNS},
		{Type: cpAttrInternalIPv6PCSCF},
		{Type: cpAttr3GPPIPv6Prefix},
	}
	switch ipStack {
	case "ipv4":
		return ipv4Attrs
	case "ipv6":
		return ipv6Attrs
	default:
		return append(ipv4Attrs, ipv6Attrs...)
	}
}

func buildTrafficSelectorsForIPStack(ipStack string) []ikev2.TrafficSelector {
	ipStack = strings.ToLower(strings.TrimSpace(ipStack))
	v4 := ikev2.NewTrafficSelectorIPV4(net.IPv4(0, 0, 0, 0), net.IPv4(255, 255, 255, 255), 0, 0xffff, 0)
	v6Start := make(net.IP, net.IPv6len)
	v6End := make(net.IP, net.IPv6len)
	for i := range v6End {
		v6End[i] = 0xff
	}
	v6 := ikev2.NewTrafficSelectorIPV6(v6Start, v6End, 0, 0xffff, 0)
	switch ipStack {
	case "ipv4":
		return []ikev2.TrafficSelector{v4}
	case "ipv6":
		return []ikev2.TrafficSelector{v6}
	default:
		return []ikev2.TrafficSelector{v4, v6}
	}
}

func cloneTrafficSelectors(in []ikev2.TrafficSelector) []ikev2.TrafficSelector {
	out := make([]ikev2.TrafficSelector, len(in))
	for i, ts := range in {
		out[i] = ts
		out[i].StartAddr = clone(ts.StartAddr)
		out[i].EndAddr = clone(ts.EndAddr)
	}
	return out
}

func (s *Session) buildIKEAuthFinalPacket(messageID uint32) ([]byte, error) {
	payloads, err := s.buildIKEAuthFinalPayloads()
	if err != nil {
		return nil, err
	}
	return s.buildEncryptedPacket(ikev2.ExchangeIKE_AUTH, messageID, payloads)
}

func (s *Session) buildIKEAuthFinalPayloads() ([]ikev2.Payload, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	identity := s.currentIKEIdentity()
	if identity == "" {
		return nil, errors.New("IKE_AUTH identity unavailable")
	}
	authData, err := s.computeIKEAuthData(true, encodeIDPayloadBody(ikev2.IDTypeRFC822Addr, []byte(identity)))
	if err != nil {
		return nil, err
	}
	return []ikev2.Payload{
		&ikev2.EncryptedPayloadAuth{Method: ikev2.AuthMethodSharedKeyMIC, Data: authData},
	}, nil
}

func (s *Session) verifyResponderAuth(auth *ikev2.EncryptedPayloadAuth, idr *ikev2.EncryptedPayloadID) error {
	if s == nil {
		return ErrNotImplemented
	}
	if auth == nil {
		s.logResponderAuthMissing()
		return errors.New("ePDG AUTH payload missing")
	}
	if auth.Method != ikev2.AuthMethodSharedKeyMIC {
		return fmt.Errorf("unexpected ePDG AUTH method %d", auth.Method)
	}
	if idr == nil {
		idr = s.cachedResponderIDr()
	}
	if idr == nil {
		return errors.New("ePDG IDr payload missing for AUTH verification")
	}
	idBody, err := idr.Encode()
	if err != nil {
		return err
	}
	want, err := s.computeIKEAuthData(false, idBody)
	if err != nil {
		return err
	}
	if !hmac.Equal(auth.Data, want) {
		return errors.New("ePDG AUTH verification failed")
	}
	s.logResponderAuthVerified()
	return nil
}

func (s *Session) handleIKEAuthFinalResp(data []byte) error {
	if s == nil {
		return ErrNotImplemented
	}
	packet, err := s.decryptAndParse(data)
	if err != nil {
		return err
	}
	return s.handleParsedIKEAuthFinalResp(packet, data)
}

func (s *Session) handleParsedIKEAuthFinalResp(packet *ikev2.IKEPacket, data []byte) error {
	if packet == nil || packet.Header == nil || packet.Header.ExchangeType != ikev2.ExchangeIKE_AUTH {
		return errors.New("unexpected IKE_AUTH final response")
	}

	var idr *ikev2.EncryptedPayloadID
	var auth *ikev2.EncryptedPayloadAuth
	var cp *ikev2.EncryptedPayloadCP
	var sa *ikev2.EncryptedPayloadSA
	var tsi *ikev2.EncryptedPayloadTS
	var tsr *ikev2.EncryptedPayloadTS
	authLifetime := 0
	hasAuthLifetime := false
	for _, payload := range packet.Payloads {
		switch p := payload.(type) {
		case *ikev2.EncryptedPayloadID:
			if p.PayloadType == ikev2.PayloadIDr {
				idr = p
			}
		case *ikev2.EncryptedPayloadAuth:
			auth = p
		case *ikev2.EncryptedPayloadCP:
			cp = p
		case *ikev2.EncryptedPayloadSA:
			sa = p
		case *ikev2.EncryptedPayloadTS:
			switch p.PayloadType {
			case ikev2.PayloadTSi:
				tsi = p
			case ikev2.PayloadTSr:
				tsr = p
			}
		case *ikev2.EncryptedPayloadNotify:
			if p.NotifyType == ikev2.NotifyCookie {
				return &NegotiationError{Reason: "unexpected cookie in IKE_AUTH final response"}
			}
			if p.NotifyType == ikev2.NotifyAuthLifetime {
				lifetime, err := authLifetimeSecondsFromNotify(p)
				if err != nil {
					return err
				}
				authLifetime = lifetime
				hasAuthLifetime = true
			}
		}
	}
	if idr != nil {
		s.rememberResponderIDr(idr)
	}
	if err := s.verifyResponderAuth(auth, idr); err != nil {
		return err
	}

	var childSPIr uint32
	if spi, ok := childResponderSPIFromSA(sa); ok {
		childSPIr = spi
	}
	if childSPIr != 0 {
		if err := s.installChildSAs(sa, childSPIr, nil); err != nil {
			return err
		}
	}
	s.mu.Lock()
	if hasAuthLifetime {
		s.authLifetime = authLifetime
	}
	if childSPIr != 0 {
		s.childSPIr = childSPIr
	}
	if cp != nil {
		s.cpConfig = ikev2.ParseCPConfig(cp)
	}
	if tsi != nil {
		s.tsi = cloneTrafficSelectors(tsi.Selectors)
	}
	if tsr != nil {
		s.tsr = cloneTrafficSelectors(tsr.Selectors)
	}
	s.respMsgBuffer = clone(data)
	s.established = true
	if s.nextMessageID <= packet.Header.MessageID {
		s.nextMessageID = packet.Header.MessageID + 1
	}
	s.mu.Unlock()
	if hasAuthLifetime {
		s.logAuthLifetimeUpdated(authLifetime, "ike_auth")
	}
	return nil
}

func childResponderSPIFromSA(sa *ikev2.EncryptedPayloadSA) (uint32, bool) {
	if sa == nil {
		return 0, false
	}
	for _, proposal := range sa.Proposals {
		if proposal.ProtocolID == ikev2.ProtocolESP && len(proposal.SPI) == 4 {
			return binary.BigEndian.Uint32(proposal.SPI), true
		}
	}
	return 0, false
}

func ikeResponderSPIFromSA(sa *ikev2.EncryptedPayloadSA) (uint64, bool) {
	if sa == nil {
		return 0, false
	}
	for _, proposal := range sa.Proposals {
		if proposal.ProtocolID == ikev2.ProtocolIKE && len(proposal.SPI) == 8 {
			return binary.BigEndian.Uint64(proposal.SPI), true
		}
	}
	return 0, false
}

func (s *Session) computeIKEAuthData(initiator bool, idPayloadBody []byte) ([]byte, error) {
	if len(idPayloadBody) == 0 {
		return nil, errors.New("IKE_AUTH ID payload unavailable")
	}
	prf, msk, keys, msg, nonce, err := s.ikeAuthInputs(initiator)
	if err != nil {
		return nil, err
	}
	keyPad := prf.Compute(msk, []byte("Key Pad for IKEv2"))
	defer ikev2.Wipe(keyPad)
	authKey := keys.SKPi
	if !initiator {
		authKey = keys.SKPr
	}
	if len(authKey) == 0 {
		return nil, errors.New("IKE_AUTH SK_p unavailable")
	}
	macedID := prf.Compute(authKey, idPayloadBody)
	defer ikev2.Wipe(macedID)
	signedOctets := make([]byte, 0, len(msg)+len(nonce)+len(macedID))
	signedOctets = append(signedOctets, msg...)
	signedOctets = append(signedOctets, nonce...)
	signedOctets = append(signedOctets, macedID...)
	defer ikev2.Wipe(signedOctets)
	return prf.Compute(keyPad, signedOctets), nil
}

func (s *Session) ikeAuthInputs(initiator bool) (ikev2.PRF, []byte, *ikev2.IKESAKeys, []byte, []byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.prf == nil {
		return nil, nil, nil, nil, nil, errors.New("IKE PRF unavailable")
	}
	msk := clone(s.eapKeys.MSK)
	if !s.eapKeySet || len(msk) == 0 {
		return nil, nil, nil, nil, nil, errors.New("EAP MSK unavailable")
	}
	keys := cloneIKESAKeys(s.keys)
	if keys == nil {
		return nil, nil, nil, nil, nil, errors.New("IKE SA keys unavailable")
	}
	msg := clone(s.msgBuffer)
	nonce := clone(s.nr)
	if !initiator {
		msg = clone(s.respMsgBuffer)
		nonce = clone(s.ni)
	}
	if len(msg) == 0 {
		return nil, nil, nil, nil, nil, errors.New("IKE_AUTH signed message buffer unavailable")
	}
	if len(nonce) == 0 {
		return nil, nil, nil, nil, nil, errors.New("IKE_AUTH nonce unavailable")
	}
	return s.prf, msk, keys, msg, nonce, nil
}

func (s *Session) currentIKEIdentity() string {
	if s == nil || s.cfg == nil {
		return ""
	}
	s.mu.RLock()
	eapIdentity := strings.TrimSpace(s.eapIdentity)
	s.mu.RUnlock()
	if eapIdentity != "" {
		return eapIdentity
	}
	if fastID := strings.TrimSpace(s.cfg.FastReauthID); fastID != "" {
		return fastID
	}
	return s.currentEAPIdentity()
}

func encodeIDPayloadBody(idType byte, data []byte) []byte {
	out := make([]byte, 4+len(data))
	out[0] = idType
	copy(out[4:], data)
	return out
}
