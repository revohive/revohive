package swu

import (
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"github.com/iniwex5/vowifi-go/internal/ipsec"
)

// childSAState owns the negotiated ESP pair and inner-network configuration.
type childSAState struct {
	childSPIi  uint32
	childSPIr  uint32
	childSAIn  *ipsec.SecurityAssociation
	childSAOut *ipsec.SecurityAssociation
	cpConfig   ikev2.CPConfig
	tsi        []ikev2.TrafficSelector
	tsr        []ikev2.TrafficSelector
}

type childSAKeySpec struct {
	encKeyLen   int
	integKeyLen int
	encAlg      string
	integAlg    string
	aead        bool
}

func (s *Session) installChildSAs(sa *ikev2.EncryptedPayloadSA, childSPIr uint32, extraSeed []byte) error {
	seed, childSPIi, err := s.childSASeed(extraSeed)
	if err != nil {
		return err
	}
	return s.installChildSAsWithSeed(sa, childSPIi, childSPIr, seed)
}

func (s *Session) installChildSAsWithSeed(sa *ikev2.EncryptedPayloadSA, childSPIi, childSPIr uint32, seed []byte) error {
	if s == nil {
		return ErrNotImplemented
	}
	if childSPIi == 0 {
		return errors.New("Child SA initiator SPI unavailable")
	}
	if childSPIr == 0 {
		return errors.New("Child SA responder SPI unavailable")
	}
	proposal, err := selectedESPProposal(sa)
	if err != nil {
		return err
	}
	spec, err := espChildSAKeySpec(proposal)
	if err != nil {
		return err
	}
	authLifetime := authLifetimeSecondsFromESPProposal(proposal)
	keymat, err := s.deriveChildSAKeyMaterialFromSeed(spec.encKeyLen, spec.integKeyLen, seed)
	if err != nil {
		return err
	}
	defer ikev2.Wipe(keymat)
	if len(keymat) != 2*(spec.encKeyLen+spec.integKeyLen) {
		return errors.New("Child SA KEYMAT length mismatch")
	}
	off := 0
	take := func(n int) []byte {
		out := clone(keymat[off : off+n])
		off += n
		return out
	}
	outEnc := take(spec.encKeyLen)
	outInteg := take(spec.integKeyLen)
	inEnc := take(spec.encKeyLen)
	inInteg := take(spec.integKeyLen)

	var childSAOut, childSAIn *ipsec.SecurityAssociation
	if spec.aead {
		childSAOut = ipsec.NewSecurityAssociation(childSPIr, spec.encAlg, outEnc, spec.integAlg, outInteg)
		childSAIn = ipsec.NewSecurityAssociation(childSPIi, spec.encAlg, inEnc, spec.integAlg, inInteg)
	} else {
		childSAOut = ipsec.NewSecurityAssociationCBC(childSPIr, spec.encAlg, outEnc, spec.integAlg, outInteg)
		childSAIn = ipsec.NewSecurityAssociationCBC(childSPIi, spec.encAlg, inEnc, spec.integAlg, inInteg)
	}
	// Inbound SA gets an anti-replay window (RFC 4303 §3.4.3).
	childSAIn.ReplayWindow = ipsec.NewAntiReplayWindow(s.cfg.ReplayWindow)
	s.mu.Lock()
	s.childSPIi = childSPIi
	s.childSPIr = childSPIr
	s.childSAOut = childSAOut
	s.childSAIn = childSAIn
	if authLifetime > 0 {
		s.authLifetime = authLifetime
	}
	s.mu.Unlock()
	s.logChildSANegotiated(proposal, childSPIi, childSPIr, spec)
	return nil
}

func selectedESPProposal(sa *ikev2.EncryptedPayloadSA) (ikev2.Proposal, error) {
	if sa == nil {
		return ikev2.Proposal{}, errors.New("Child SA response missing SA payload")
	}
	for _, proposal := range sa.Proposals {
		if proposal.ProtocolID == ikev2.ProtocolESP {
			return proposal, nil
		}
	}
	return ikev2.Proposal{}, errors.New("Child SA response missing ESP proposal")
}

func authLifetimeSecondsFromESPProposal(proposal ikev2.Proposal) int {
	for _, transform := range proposal.Transforms {
		for _, attr := range transform.Attributes {
			if attr.Type != ikev2.Attr3GPPAuthLifetime || len(attr.Data) < 4 {
				continue
			}
			lifetime := binary.BigEndian.Uint32(attr.Data[:4])
			maxInt := int(^uint(0) >> 1)
			if uint64(lifetime) > uint64(maxInt) {
				return maxInt
			}
			return int(lifetime)
		}
	}
	return 0
}

func authLifetimeSecondsFromNotify(notify *ikev2.EncryptedPayloadNotify) (int, error) {
	if notify == nil || notify.NotifyType != ikev2.NotifyAuthLifetime {
		return 0, errors.New("AUTH_LIFETIME notify unavailable")
	}
	if notify.ProtocolID != 0 || notify.SPISize != 0 || len(notify.SPI) != 0 {
		return 0, errors.New("AUTH_LIFETIME notify has invalid protocol or SPI")
	}
	if len(notify.Data) != 4 {
		return 0, fmt.Errorf("AUTH_LIFETIME notify length %d, want 4", len(notify.Data))
	}
	lifetime := binary.BigEndian.Uint32(notify.Data)
	if lifetime == 0 {
		// RFC 4478 defines zero as "reauthenticate immediately". Represent that as
		// one second so the timer remains armed without creating a synchronous
		// reauthentication loop inside IKE_AUTH processing.
		return 1, nil
	}
	maxInt := int(^uint(0) >> 1)
	if uint64(lifetime) > uint64(maxInt) {
		return maxInt, nil
	}
	return int(lifetime), nil
}

func espChildSAKeySpec(proposal ikev2.Proposal) (childSAKeySpec, error) {
	var encTransform ikev2.Transform
	var hasEnc bool
	var integTransform ikev2.Transform
	var hasInteg bool
	for _, transform := range proposal.Transforms {
		switch transform.Type {
		case ikev2.TransformEncryption:
			encTransform = transform
			hasEnc = true
		case ikev2.TransformIntegrity:
			integTransform = transform
			hasInteg = true
		}
	}
	if !hasEnc {
		return childSAKeySpec{}, errors.New("Child SA ESP proposal missing encryption transform")
	}
	switch encTransform.ID {
	case ikev2.ENCR_AES_CBC:
	case ikev2.ENCR_AES_GCM_16:
	default:
		return childSAKeySpec{}, fmt.Errorf("unsupported Child SA ESP encryption transform %d", encTransform.ID)
	}
	encKeyLen := encryptionKeyLenBytes(encTransform)
	if encKeyLen == 0 {
		return childSAKeySpec{}, errors.New("Child SA ESP encryption key length unavailable")
	}
	if encTransform.ID == ikev2.ENCR_AES_GCM_16 {
		return childSAKeySpec{
			encKeyLen: encKeyLen + 4,
			encAlg:    "aes-gcm-16",
			integAlg:  "none",
			aead:      true,
		}, nil
	}
	if !hasInteg {
		return childSAKeySpec{}, errors.New("Child SA ESP proposal missing integrity transform")
	}
	integKeyLen := integrityKeyLenBytes(integTransform.ID)
	if integKeyLen == 0 {
		return childSAKeySpec{}, fmt.Errorf("unsupported Child SA ESP integrity transform %d", integTransform.ID)
	}
	integAlg, err := espIntegrityAlgLabel(integTransform.ID)
	if err != nil {
		return childSAKeySpec{}, err
	}
	return childSAKeySpec{
		encKeyLen:   encKeyLen,
		integKeyLen: integKeyLen,
		encAlg:      "aes-cbc",
		integAlg:    integAlg,
	}, nil
}

func espIntegrityAlgLabel(id uint16) (string, error) {
	switch id {
	case ikev2.AUTH_HMAC_SHA1_96:
		return "hmac-sha1-96", nil
	case ikev2.AUTH_HMAC_SHA2_256_128:
		return "hmac-sha256-128", nil
	case ikev2.AUTH_HMAC_SHA2_384_192:
		return "hmac-sha384-192", nil
	case ikev2.AUTH_HMAC_SHA2_512_256:
		return "hmac-sha512-256", nil
	default:
		return "", fmt.Errorf("unsupported Child SA ESP integrity transform %d", id)
	}
}

func (s *Session) childSASeed(extraSeed []byte) ([]byte, uint32, error) {
	if s == nil {
		return nil, 0, ErrNotImplemented
	}
	s.mu.RLock()
	ni := clone(s.ni)
	nr := clone(s.nr)
	childSPIi := s.childSPIi
	s.mu.RUnlock()
	if len(ni) == 0 || len(nr) == 0 {
		return nil, 0, errors.New("IKE nonces unavailable for Child SA KEYMAT")
	}
	seed := make([]byte, 0, len(ni)+len(nr)+len(extraSeed))
	seed = append(seed, ni...)
	seed = append(seed, nr...)
	seed = append(seed, extraSeed...)
	return seed, childSPIi, nil
}

func (s *Session) deriveChildSAKeyMaterialFromSeed(encKeyLen, integKeyLen int, seed []byte) ([]byte, error) {
	if encKeyLen <= 0 {
		return nil, errors.New("Child SA encryption key length unavailable")
	}
	if integKeyLen < 0 {
		return nil, errors.New("Child SA integrity key length invalid")
	}
	s.mu.RLock()
	prf := s.prf
	var skd []byte
	if s.keys != nil {
		skd = clone(s.keys.SKD)
	}
	s.mu.RUnlock()
	if prf == nil {
		return nil, errors.New("IKE PRF unavailable for Child SA KEYMAT")
	}
	if len(skd) == 0 {
		return nil, errors.New("SK_d unavailable for Child SA KEYMAT")
	}
	if len(seed) == 0 {
		return nil, errors.New("Child SA KEYMAT seed unavailable")
	}
	totalLen := 2 * (encKeyLen + integKeyLen)
	keymat, err := ikev2.PrfPlus(prf, skd, seed, totalLen)
	if err != nil {
		return nil, err
	}
	return keymat, nil
}
