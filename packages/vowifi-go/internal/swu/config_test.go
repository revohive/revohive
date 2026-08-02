package swu

import (
	"reflect"
	"testing"
)

func TestDefaultConfigIsExplicitAndCarrierNeutral(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.APN != "ims" || cfg.IPStack != "dual" || cfg.AKAChallengeMode != "minimal" || !cfg.AllowEncryption {
		t.Fatalf("default SWu profile = %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.IKEProposals, DefaultIKEProposals) || !reflect.DeepEqual(cfg.ESPProposals, DefaultESPProposals) {
		t.Fatalf("default SWu proposals IKE=%v ESP=%v", cfg.IKEProposals, cfg.ESPProposals)
	}

	cfg.IKEProposals[0] = "mutated"
	cfg.ESPProposals[0] = "mutated"
	fresh := DefaultConfig()
	if fresh.IKEProposals[0] != DefaultIKEProposals[0] || fresh.ESPProposals[0] != DefaultESPProposals[0] {
		t.Fatalf("mutating one default config changed a fresh instance: %+v", fresh)
	}
}
