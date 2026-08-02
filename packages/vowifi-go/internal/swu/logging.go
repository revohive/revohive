package swu

import (
	"fmt"
	"github.com/iniwex5/vowifi-go/internal/eapaka"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"go.uber.org/zap"
	"net"
	"strconv"
	"strings"
	"time"
)

func (s *Session) swuLogFields(fields ...zap.Field) []zap.Field {
	out := make([]zap.Field, 0, len(fields)+2)
	if s != nil && s.cfg != nil {
		out = append(out,
			zap.String("trace_id", s.cfg.SessionID),
			zap.String("device_id", s.cfg.DeviceID),
		)
	}
	return append(out, fields...)
}

func (s *Session) outerTransportStats() map[string]any {
	if socket := s.Socket(); socket != nil {
		return socket.Stats()
	}
	return nil
}

func (s *Session) logIKESAInitProposalProfile(retryProfile int, proposals []string, sa *ikev2.EncryptedPayloadSA, remoteIP net.IP, remotePort uint16) {
	if s == nil || s.logger == nil {
		return
	}
	retryConfig := DefaultRetryConfig()
	remoteEndpoint := ""
	if s.cfg != nil {
		retryConfig = s.cfg.RetryConfig.normalized()
	}
	if remoteIP != nil {
		remoteEndpoint = net.JoinHostPort(remoteIP.String(), strconv.Itoa(int(remotePort)))
	}
	s.logger.Info("IKE SA_INIT 提议画像",
		s.swuLogFields(
			zap.Int("retry_profile", retryProfile),
			zap.Strings("offered_alg_set", ikeProposalLogLabels(sa)),
			zap.Strings("effective_alg_set", []string{"aes_cbc", "aes_gcm", "dh_modp/ecp", "prf_sha1/sha2", "sha1/sha2"}),
			zap.String("effective_cipher_policy", "balanced"),
			zap.Strings("configured_ike_proposals", append([]string(nil), proposals...)),
			zap.String("remote_endpoint", remoteEndpoint),
			zap.Int("retransmit_max_retries", retryConfig.MaxRetries),
			zap.Int64("retransmission_budget_ms", retryExhaustionBudget(retryConfig).Milliseconds()),
		)...,
	)
}

func (s *Session) logInvalidKEPayloadRetry(group uint16) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Warn("服务器要求切换 DH Group, 重新发起 SA_INIT",
		s.swuLogFields(zap.Uint16("preferred_group", group))...,
	)
}

func (s *Session) logSelectedIKEProposal(proposal ikev2.Proposal) {
	if s == nil || s.logger == nil {
		return
	}
	profile := selectedIKEProfileForLog(proposal)
	if proposal.Number == 1 && profile == "preferred" {
		return
	}
	s.logger.Warn("服务端未采用本地首选 IKE 画像，回落到 legacy 算法组合",
		s.swuLogFields(
			zap.Strings("configured_ike_proposals", configuredIKEProposalsForLog(s)),
			zap.String("selected_profile", profile),
			zap.String("selected_dh", selectedDHForLog(proposal)),
		)...,
	)
}

func (s *Session) logEAPAKAChallenge(identifier byte, attrs map[byte]*eapaka.Attribute) {
	if s == nil || s.logger == nil {
		return
	}
	_, hasCheckcode := attrs[eapaka.AttrCheckcode]
	_, hasResultInd := attrs[eapaka.AttrResultInd]
	_, hasBidding := attrs[eapaka.AttrBidding]
	fields := s.swuLogFields(
		zap.Uint8("eap_identifier", identifier),
		zap.Bool("has_at_checkcode", hasCheckcode),
		zap.Bool("has_at_result_ind", hasResultInd),
	)
	s.logger.Info("收到 EAP-AKA Challenge (4G 模式)", fields...)
	s.logger.Info("EAP 方法协商结果",
		s.swuLogFields(
			zap.String("server_selected_eap_method", "aka"),
			zap.Bool("has_at_bidding", hasBidding),
		)...,
	)
}

func (s *Session) logEAPSuccess() {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("收到 EAP Success", s.swuLogFields()...)
}

func (s *Session) logResponderAuthMissing() {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Warn("ePDG 未返回 AUTH payload",
		s.swuLogFields(zap.Bool("allow_missing", false))...,
	)
}

func (s *Session) logResponderAuthVerified() {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("ePDG Responder AUTH 校验通过", s.swuLogFields()...)
}

func (s *Session) logChildSANegotiated(proposal ikev2.Proposal, childSPIi, childSPIr uint32, spec childSAKeySpec) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("ePDG_SA_AUTH: IPsec ESP (Child SA) 算法协商成功",
		s.swuLogFields(
			zap.String("selected_esp", espProposalForLog(proposal)),
			zap.String("encryption", spec.encAlg),
			zap.String("integrity", spec.integAlg),
			zap.Uint32("spi_i", childSPIi),
			zap.Uint32("spi_r", childSPIr),
		)...,
	)
}

func (s *Session) logSessionEstablished(handshake time.Duration) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("会话已建立",
		s.swuLogFields(zap.String("handshake", handshake.String()))...,
	)
}

func (s *Session) logUserspaceDataPlaneStarted() {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("userspace ESP 数据平面启动", s.swuLogFields()...)
}

func (s *Session) logSARekeyTimerParams() {
	if s == nil || s.logger == nil {
		return
	}
	childRekeyInterval := secondsDuration(s.childSARekeyIntervalSeconds())
	ikeRekeyInterval := secondsDuration(s.ikeSARekeyIntervalSeconds())
	reauthInterval := secondsDuration(s.reauthIntervalSeconds())
	lifetime := s.authLifetimeIntervalSeconds()
	lifetimeSource := "negotiated"
	if lifetime <= 0 {
		lifetime = defaultSALifetimeSeconds
		lifetimeSource = "local_default"
	}
	s.logger.Info("SA Rekey 定时器启动参数",
		s.swuLogFields(
			zap.String("childRekeyInterval", childRekeyInterval.String()),
			zap.String("ikeRekeyInterval", ikeRekeyInterval.String()),
			zap.String("reauthInterval", reauthInterval.String()),
			zap.Int("authLifetime", lifetime),
			zap.String("lifetimeSource", lifetimeSource),
		)...,
	)
}

func (s *Session) logAuthLifetimeUpdated(lifetime int, source string) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("IKE AUTH_LIFETIME 已应用",
		s.swuLogFields(
			zap.Int("authLifetime", lifetime),
			zap.String("source", strings.TrimSpace(source)),
		)...,
	)
}

func configuredIKEProposalsForLog(s *Session) []string {
	if s == nil || s.cfg == nil || len(s.cfg.IKEProposals) == 0 {
		return append([]string(nil), DefaultIKEProposals...)
	}
	return append([]string(nil), s.cfg.IKEProposals...)
}

func ikeProposalLogLabels(sa *ikev2.EncryptedPayloadSA) []string {
	if sa == nil {
		return nil
	}
	out := make([]string, 0, len(sa.Proposals))
	for i, proposal := range sa.Proposals {
		number := int(proposal.Number)
		if number == 0 {
			number = i + 1
		}
		out = append(out, fmt.Sprintf("p%d:%s", number, ikeProposalForLog(proposal)))
	}
	return out
}

func ikeProposalForLog(proposal ikev2.Proposal) string {
	return strings.Join([]string{
		encryptionTransformForLog(findProposalTransform(proposal, ikev2.TransformEncryption)),
		integrityTransformForLog(findProposalTransform(proposal, ikev2.TransformIntegrity)),
		prfTransformForLog(findProposalTransform(proposal, ikev2.TransformPRF)),
		dhTransformForLog(findProposalTransform(proposal, ikev2.TransformDiffieHellman), false),
	}, "-")
}

func espProposalForLog(proposal ikev2.Proposal) string {
	parts := []string{encryptionTransformForLog(findProposalTransform(proposal, ikev2.TransformEncryption))}
	if integ := integrityTransformForLog(findProposalTransform(proposal, ikev2.TransformIntegrity)); integ != "none" {
		parts = append(parts, integ)
	}
	return strings.Join(parts, "-")
}

func selectedIKEProfileForLog(proposal ikev2.Proposal) string {
	integ := findProposalTransform(proposal, ikev2.TransformIntegrity)
	prf := findProposalTransform(proposal, ikev2.TransformPRF)
	dh := findProposalTransform(proposal, ikev2.TransformDiffieHellman)
	if integ != nil && integ.ID == ikev2.AUTH_HMAC_SHA1_96 {
		return "sha1_legacy"
	}
	if prf != nil && prf.ID == ikev2.PRF_HMAC_SHA1 {
		return "sha1_legacy"
	}
	if dh != nil && dh.ID == ikev2.DH_MODP1024 {
		return "dh_modp1024"
	}
	return "preferred"
}

func selectedDHForLog(proposal ikev2.Proposal) string {
	return dhTransformForLog(findProposalTransform(proposal, ikev2.TransformDiffieHellman), true)
}

func findProposalTransform(proposal ikev2.Proposal, transformType uint8) *ikev2.Transform {
	for i := range proposal.Transforms {
		if proposal.Transforms[i].Type == transformType {
			return &proposal.Transforms[i]
		}
	}
	return nil
}

func encryptionTransformForLog(t *ikev2.Transform) string {
	if t == nil {
		return "none"
	}
	switch t.ID {
	case ikev2.ENCR_AES_CBC:
		return "aes_cbc"
	case ikev2.ENCR_AES_GCM_16:
		return "aes_gcm"
	case ikev2.ENCR_AES_CTR:
		return "aes_ctr"
	default:
		return fmt.Sprintf("encr_%d", t.ID)
	}
}

func integrityTransformForLog(t *ikev2.Transform) string {
	if t == nil {
		return "none"
	}
	switch t.ID {
	case ikev2.AUTH_HMAC_SHA1_96:
		return "hmac_sha1_96"
	case ikev2.AUTH_HMAC_SHA2_256_128:
		return "hmac_sha2_256_128"
	case ikev2.AUTH_HMAC_SHA2_384_192:
		return "hmac_sha2_384_192"
	case ikev2.AUTH_HMAC_SHA2_512_256:
		return "hmac_sha2_512_256"
	default:
		return fmt.Sprintf("integ_%d", t.ID)
	}
}

func prfTransformForLog(t *ikev2.Transform) string {
	if t == nil {
		return "none"
	}
	switch t.ID {
	case ikev2.PRF_HMAC_SHA1:
		return "hmac_sha1"
	case ikev2.PRF_HMAC_SHA2_256:
		return "hmac_sha2_256"
	case ikev2.PRF_HMAC_SHA2_384:
		return "hmac_sha2_384"
	case ikev2.PRF_HMAC_SHA2_512:
		return "hmac_sha2_512"
	default:
		return fmt.Sprintf("prf_%d", t.ID)
	}
}

func dhTransformForLog(t *ikev2.Transform, upper bool) string {
	if t == nil {
		return "none"
	}
	label := ""
	switch t.ID {
	case ikev2.DH_MODP1024:
		label = "modp_1024"
	case ikev2.DH_MODP1536:
		label = "modp_1536"
	case ikev2.DH_MODP2048:
		label = "modp_2048"
	case ikev2.DH_MODP3072:
		label = "modp_3072"
	case ikev2.DH_MODP4096:
		label = "modp_4096"
	case ikev2.DH_ECP256:
		label = "ecp_256"
	case ikev2.DH_ECP384:
		label = "ecp_384"
	default:
		label = fmt.Sprintf("dh_%d", t.ID)
	}
	if upper {
		return strings.ToUpper(label)
	}
	return label
}
