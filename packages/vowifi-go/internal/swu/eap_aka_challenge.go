package swu

import (
	"crypto/sha1"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iniwex5/vowifi-go/internal/eapaka"
	"github.com/iniwex5/vowifi-go/simauth"
	"go.uber.org/zap"
)

func (s *Session) handleEAPAKAIdentity(packet *eapaka.EAPPacket) ([]byte, error) {
	identity := s.currentEAPIdentity()
	if identity == "" {
		return nil, errors.New("EAP identity unavailable")
	}
	attrs := eapaka.AppendAttributes(eapaka.ATIdentity(identity))
	response := (&eapaka.EAPPacket{
		Code:       eapaka.CodeResponse,
		Identifier: packet.Identifier,
		Type:       eapaka.TypeAKA,
		Subtype:    eapaka.SubtypeAKAIdentity,
		Data:       attrs,
	}).Encode()
	s.rememberAKAIdentityExchange(packet.Encode(), response)
	return response, nil
}

func (s *Session) handleEAPAKAChallenge(packet *eapaka.EAPPacket) ([]byte, error) {
	attrs, err := eapaka.ParseAttributes(packet.Data)
	if err != nil {
		return nil, err
	}
	s.logEAPAKAChallenge(packet.Identifier, attrs)
	randBytes, err := akaAttribute16(attrs, eapaka.AttrRAND)
	if err != nil {
		return nil, err
	}
	autnBytes, err := akaAttribute16(attrs, eapaka.AttrAUTN)
	if err != nil {
		return nil, err
	}
	provider := s.currentAKAProvider()
	if provider == nil {
		return nil, errors.New("AKA provider unavailable")
	}
	akaStartedAt := time.Now()
	akaResult, akaErr := provider.CalculateAKA(randBytes, autnBytes)
	akaElapsed := time.Since(akaStartedAt)
	// Some legacy providers returned AUTS with a nil error.  Accept that shape as
	// a synchronization failure too, while the host adapters now consistently
	// return simauth.ErrSyncFailure.
	if len(akaResult.AUTS) > 0 && (errors.Is(akaErr, simauth.ErrSyncFailure) ||
		(len(akaResult.RES) == 0 && len(akaResult.CK) == 0 && len(akaResult.IK) == 0)) {
		if s.logger != nil {
			s.logger.Warn("EAP-AKA SIM 序列号不同步，发送 AT_AUTS",
				s.swuLogFields(
					zap.Uint8("eap_identifier", packet.Identifier),
					zap.Int("auts_len", len(akaResult.AUTS)),
					zap.Int64("sim_aka_elapsed_ms", akaElapsed.Milliseconds()),
				)...,
			)
		}
		return eapaka.BuildSyncFailureResponse(eapaka.TypeAKA, packet.Identifier, akaResult.AUTS), nil
	}
	if akaErr != nil {
		return nil, akaErr
	}
	if len(akaResult.RES) == 0 || len(akaResult.CK) == 0 || len(akaResult.IK) == 0 {
		return nil, errors.New("AKA result incomplete")
	}
	identity := s.currentEAPIdentityForKeyDerivation()
	if identity == "" {
		return nil, errors.New("EAP key identity unavailable")
	}
	keys := eapaka.DeriveAKAKeys(identity, akaResult.IK, akaResult.CK)
	if _, ok := attrs[eapaka.AttrMAC]; !ok {
		return nil, eapaka.ErrATMACMissing
	}
	if err := eapaka.VerifyATMAC(packet.Encode(), eapaka.TypeAKA, keys.KAut); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.eapKeys = cloneEAPKeys(keys)
	s.eapKeySet = true
	s.eapIdentity = identity
	s.mu.Unlock()

	responseAttrs := eapaka.AppendAttributes(eapaka.ATRES(akaResult.RES), eapaka.ATMACPlaceholder())
	responseAttrs, responseHasCheckcode, responseHasResultInd := s.appendAKAChallengeMetaAttrs(responseAttrs, attrs)
	response, err := eapaka.BuildSignedEAPResponse(eapaka.TypeAKA, packet.Identifier, eapaka.SubtypeAKAChallenge, responseAttrs, keys.KAut)
	if err != nil {
		return nil, err
	}
	// Catch an internal response-layout regression before putting an invalid RES
	// response on the wire.  This mirrors the binary's MAC self-check path.
	if err := eapaka.VerifyATMAC(response, eapaka.TypeAKA, keys.KAut); err != nil {
		return nil, fmt.Errorf("self-check EAP-AKA response: %w", err)
	}
	if s.logger != nil {
		s.logger.Info("EAP-AKA Challenge 响应已生成",
			s.swuLogFields(
				zap.Uint8("eap_identifier", packet.Identifier),
				zap.Int("res_len", len(akaResult.RES)),
				zap.Int64("sim_aka_elapsed_ms", akaElapsed.Milliseconds()),
				zap.String("aka_challenge_mode", s.configuredAKAChallengeMode()),
				zap.Bool("response_has_at_checkcode", responseHasCheckcode),
				zap.Bool("response_has_at_result_ind", responseHasResultInd),
			)...,
		)
	}
	return response, nil
}

const (
	akaChallengeModeMinimal   = "minimal"
	akaChallengeModeCheckcode = "checkcode"
	akaChallengeModeRecompute = "recompute"
	akaChallengeModeOmit      = "omit"
)

// normalizeAKAChallengeMode preserves the aliases accepted by the reference
// implementation.  Empty configuration intentionally means "minimal": only
// answer AT_CHECKCODE when the peer supplied a non-empty value.
func normalizeAKAChallengeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "minimal":
		return akaChallengeModeMinimal
	case "echo", "checkcode":
		return akaChallengeModeCheckcode
	case "recalc", "recompute":
		return akaChallengeModeRecompute
	case "off", "none", "omit", "no_check", "no_checkcode":
		return akaChallengeModeOmit
	default:
		return strings.ToLower(strings.TrimSpace(mode))
	}
}

func (s *Session) appendAKAChallengeMetaAttrs(response []byte, challenge map[byte]*eapaka.Attribute) ([]byte, bool, bool) {
	mode := s.configuredAKAChallengeMode()
	checkcodeAttr, hasCheckcode := challenge[eapaka.AttrCheckcode]
	hasCheckcodeValue := hasCheckcode && checkcodeAttr != nil && len(checkcodeAttr.Value) > 2
	metaEnabled := mode == akaChallengeModeCheckcode || mode == akaChallengeModeRecompute ||
		(mode == akaChallengeModeMinimal && hasCheckcodeValue)
	if !metaEnabled {
		return response, false, false
	}
	resultInd := false
	if _, ok := challenge[eapaka.AttrResultInd]; ok {
		response = append(response, eapaka.ATResultInd().Encode()...)
		resultInd = true
	}

	var checkcode []byte
	switch mode {
	case akaChallengeModeMinimal:
		// The binary's minimal path only engages when the peer supplied an actual
		// checkcode after the two reserved bytes.
		if hasCheckcodeValue {
			checkcode = s.calculateAKACheckcode()
		}
	case akaChallengeModeCheckcode:
		// "checkcode" (and its "echo" alias) preserves the peer value byte for
		// byte, including the two reserved bytes.
		if hasCheckcodeValue {
			response = append(response, eapaka.NewAttribute(eapaka.AttrCheckcode, checkcodeAttr.Value).Encode()...)
			return response, true, resultInd
		}
	case akaChallengeModeRecompute:
		if hasCheckcode {
			checkcode = s.calculateAKACheckcode()
		}
	default:
		// Unknown values are deliberately conservative and add no checkcode.
	}
	if len(checkcode) > 0 {
		response = append(response, eapaka.ATCheckcode(checkcode).Encode()...)
		return response, true, resultInd
	}
	return response, false, resultInd
}

func (s *Session) configuredAKAChallengeMode() string {
	if s == nil || s.cfg == nil {
		return akaChallengeModeMinimal
	}
	return normalizeAKAChallengeMode(s.cfg.AKAChallengeMode)
}

func (s *Session) rememberAKAIdentityExchange(request, response []byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.akaIdentityTranscript = append(s.akaIdentityTranscript, clone(request), clone(response))
	s.mu.Unlock()
}

func (s *Session) calculateAKACheckcode() []byte {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	transcript := make([][]byte, len(s.akaIdentityTranscript))
	for i := range s.akaIdentityTranscript {
		transcript[i] = clone(s.akaIdentityTranscript[i])
	}
	s.mu.RUnlock()
	h := sha1.New()
	for _, packet := range transcript {
		_, _ = h.Write(packet)
	}
	return h.Sum(nil)
}
