package swu

import (
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"strings"
)

func buildAlgorithmPlan(cfg *Config) algorithmPlan {
	if cfg == nil {
		return algorithmPlan{Policy: "default", Allowed: map[string]bool{"esp": true, "ike": true}, Encryption: true}
	}
	policy := normalizeAlgorithmPolicy(cfg.AlgorithmPolicy)
	plan := algorithmPlan{
		Policy:     policy,
		Allowed:    make(map[string]bool),
		Encryption: cfg.AllowEncryption && policy != "plain",
	}
	if !plan.Encryption {
		return plan
	}
	proposals := append([]string(nil), cfg.IKEProposals...)
	proposals = append(proposals, cfg.ESPProposals...)
	if len(proposals) == 0 {
		plan.Allowed["ike"] = true
		plan.Allowed["esp"] = true
		return plan
	}
	for _, proposal := range proposals {
		name := normalizeLegacyName(proposal)
		switch {
		case strings.Contains(name, "esp"):
			plan.Allowed["esp"] = true
		case strings.Contains(name, "ike"):
			plan.Allowed["ike"] = true
		default:
			plan.Allowed["ike"] = true
			plan.Allowed["esp"] = true
		}
	}
	return plan
}

func (s *Session) configureDefaultAlgorithms() {
	if s == nil {
		return
	}
	prfID := ikev2.PRF_HMAC_SHA2_256
	encKeyLen := 32
	integKeyLen := 32
	proposals := append([]string(nil), s.cfg.IKEProposals...)
	if len(proposals) == 0 {
		proposals = []string{"aes256-sha256-prfsha256-modp2048"}
	}
	for _, proposal := range proposals {
		name := normalizeLegacyName(proposal)
		switch {
		case strings.Contains(name, "prfsha1"):
			prfID = ikev2.PRF_HMAC_SHA1
		case strings.Contains(name, "prfsha384"):
			prfID = ikev2.PRF_HMAC_SHA2_384
		case strings.Contains(name, "prfsha512"):
			prfID = ikev2.PRF_HMAC_SHA2_512
		case strings.Contains(name, "prfsha256"):
			prfID = ikev2.PRF_HMAC_SHA2_256
		}
		switch {
		case strings.Contains(name, "aes128"):
			encKeyLen = 16
		case strings.Contains(name, "aes192"):
			encKeyLen = 24
		case strings.Contains(name, "aes256"):
			encKeyLen = 32
		}
		switch {
		case strings.Contains(name, "sha1"):
			integKeyLen = 20
		case strings.Contains(name, "sha384"):
			integKeyLen = 48
		case strings.Contains(name, "sha512"):
			integKeyLen = 64
		case strings.Contains(name, "sha256"):
			integKeyLen = 32
		}
	}
	prf, err := ikev2.GetPRF(prfID)
	if err != nil {
		prf, _ = ikev2.GetPRF(ikev2.PRF_HMAC_SHA2_256)
	}
	s.prf = prf
	s.encKeyLen = encKeyLen
	s.integKeyLen = integKeyLen
}

func (s *Session) applySelectedIKEProposal(sa *ikev2.EncryptedPayloadSA) error {
	if s == nil {
		return ErrNotImplemented
	}
	if sa == nil || len(sa.Proposals) == 0 {
		return &NegotiationError{Reason: "no IKE proposal selected"}
	}
	proposal := sa.Proposals[0]
	if proposal.ProtocolID != ikev2.ProtocolIKE {
		return &NegotiationError{Reason: "selected proposal is not IKE"}
	}
	prfID := uint16(0)
	encKeyLen := 0
	integKeyLen := 0
	for _, transform := range proposal.Transforms {
		switch transform.Type {
		case ikev2.TransformEncryption:
			encKeyLen = encryptionKeyLenBytes(transform)
		case ikev2.TransformPRF:
			prfID = transform.ID
		case ikev2.TransformIntegrity:
			integKeyLen = integrityKeyLenBytes(transform.ID)
		}
	}
	if prfID == 0 {
		return &NegotiationError{Reason: "selected IKE proposal missing PRF"}
	}
	prf, err := ikev2.GetPRF(prfID)
	if err != nil {
		return err
	}
	if encKeyLen == 0 {
		return &NegotiationError{Reason: "selected IKE proposal missing encryption key length"}
	}
	s.mu.Lock()
	s.prf = prf
	s.encKeyLen = encKeyLen
	s.integKeyLen = integKeyLen
	s.mu.Unlock()
	s.logSelectedIKEProposal(proposal)
	return nil
}

func encryptionKeyLenBytes(t ikev2.Transform) int {
	switch t.ID {
	case ikev2.ENCR_AES_CBC, ikev2.ENCR_AES_CTR, ikev2.ENCR_AES_GCM_16:
		if keyBits := transformKeyLengthBits(t); keyBits > 0 {
			return keyBits / 8
		}
		return 16
	default:
		return 0
	}
}

func transformKeyLengthBits(t ikev2.Transform) int {
	for _, attr := range t.Attributes {
		if attr.Type == ikev2.AttrKeyLength {
			return int(attr.Value)
		}
	}
	return 0
}

func integrityKeyLenBytes(id uint16) int {
	switch id {
	case 0:
		return 0
	case ikev2.AUTH_HMAC_SHA1_96:
		return 20
	case ikev2.AUTH_HMAC_SHA2_256_128:
		return 32
	case ikev2.AUTH_HMAC_SHA2_384_192:
		return 48
	case ikev2.AUTH_HMAC_SHA2_512_256:
		return 64
	default:
		return 0
	}
}

func parsePRF(name string) (uint16, error) {
	return ikev2.ParsePRF(name)
}

func normalizeAlgorithmPolicy(policy string) string {
	policy = strings.ToLower(strings.TrimSpace(policy))
	switch policy {
	case "", "default", "auto":
		return "default"
	case "plain", "none", "disabled", "off":
		return "plain"
	default:
		return policy
	}
}

func normalizeLegacyName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.ReplaceAll(name, "_", "-")
	name = strings.ReplaceAll(name, "/", "-")
	return name
}

func (p algorithmPlan) effectiveAlgSetLabel() string {
	if p.Policy != "" && p.Policy != "default" {
		return p.Policy
	}
	if p.Allowed["ike"] && p.Allowed["esp"] {
		return "ike+esp"
	}
	if p.Allowed["ike"] {
		return "ike"
	}
	if p.Allowed["esp"] {
		return "esp"
	}
	return "none"
}

func (p algorithmPlan) allowsEncryption(kind string) bool {
	if !p.Encryption {
		return false
	}
	if len(p.Allowed) == 0 {
		return true
	}
	return p.Allowed[strings.ToLower(kind)]
}

func (p algorithmPlan) policyLabel() string {
	if p.Policy == "" {
		return "default"
	}
	return p.Policy
}
