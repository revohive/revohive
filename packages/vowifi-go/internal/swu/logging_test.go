package swu

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestLogSelectedIKEProposalDoesNotWarnForPreferredSHA1PRF(t *testing.T) {
	const configured = "aes256-sha256-prfsha1-modp2048"
	core, logs := observer.New(zap.InfoLevel)
	session := NewSession(&Config{IKEProposals: []string{configured}}, zap.New(core))
	proposal := mustIKE(t, configured).Proposals[0]

	session.logSelectedIKEProposal(proposal)

	if logs.FilterMessage("服务端选择非首选 IKE 提议").Len() != 0 {
		t.Fatalf("preferred SHA-1 PRF proposal produced a fallback warning: %+v", logs.All())
	}
	entries := logs.FilterMessage("IKE 算法协商成功").All()
	if len(entries) != 1 {
		t.Fatalf("negotiation success logs=%d want 1: %+v", len(entries), logs.All())
	}
	fields := entries[0].ContextMap()
	if fields["selected_proposal_number"] != int64(1) {
		t.Fatalf("selected proposal=%v want 1", fields["selected_proposal_number"])
	}
	if fields["selected_ike"] != "aes_cbc-hmac_sha2_256_128-hmac_sha1-modp_2048" {
		t.Fatalf("selected IKE=%v", fields["selected_ike"])
	}
}

func TestLogSelectedIKEProposalWarnsForLowerRankedProposal(t *testing.T) {
	configured := []string{
		"aes128-sha256-modp2048",
		"aes128-sha1-modp1024",
	}
	core, logs := observer.New(zap.InfoLevel)
	session := NewSession(&Config{IKEProposals: configured}, zap.New(core))
	proposal := mustIKE(t, configured...).Proposals[1]

	session.logSelectedIKEProposal(proposal)

	if logs.FilterMessage("IKE 算法协商成功").Len() != 0 {
		t.Fatalf("lower-ranked proposal was logged as preferred: %+v", logs.All())
	}
	entries := logs.FilterMessage("服务端选择非首选 IKE 提议").All()
	if len(entries) != 1 {
		t.Fatalf("fallback warning logs=%d want 1: %+v", len(entries), logs.All())
	}
	fields := entries[0].ContextMap()
	if fields["selected_proposal_number"] != int64(2) {
		t.Fatalf("selected proposal=%v want 2", fields["selected_proposal_number"])
	}
	if fields["selected_ike"] != "aes_cbc-hmac_sha1_96-hmac_sha1-modp_1024" {
		t.Fatalf("selected IKE=%v", fields["selected_ike"])
	}
}
