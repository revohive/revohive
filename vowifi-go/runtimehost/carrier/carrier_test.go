package carrier

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveEffectiveCarrierConfigFromEmbeddedPresets(t *testing.T) {
	ClearCarrierOverrides()
	cfg := ResolveEffectiveCarrierConfig(EffectiveCarrierConfigInput{MCC: "310", MNC: "280"})
	if cfg.PresetID != "att_310280" {
		t.Fatalf("PresetID = %q, want att_310280", cfg.PresetID)
	}
	if cfg.CustomEPDG != "epdg.epc.att.net" || cfg.APN != "ims" {
		t.Fatalf("unexpected AT&T transport fields: %+v", cfg)
	}
	if cfg.IMSIdentitySource != "isim" {
		t.Fatalf("IMSIdentitySource = %q, want isim", cfg.IMSIdentitySource)
	}
	if !cfg.E911.Enabled || cfg.E911.Provider != "att_entitlement" {
		t.Fatalf("unexpected E911 policy: %+v", cfg.E911)
	}
	if len(cfg.IKEProposals) != 1 || cfg.IKEProposals[0] != "aes128-sha256-modp2048" {
		t.Fatalf("unexpected IKE proposals: %#v", cfg.IKEProposals)
	}
	if cfg.IMSRegisterTemplate.StrictSecurityServerOffer == nil || !*cfg.IMSRegisterTemplate.StrictSecurityServerOffer {
		t.Fatalf("StrictSecurityServerOffer = %v, want explicit true", cfg.IMSRegisterTemplate.StrictSecurityServerOffer)
	}
	*cfg.IMSRegisterTemplate.StrictSecurityServerOffer = false
	fresh := ResolveEffectiveCarrierConfig(EffectiveCarrierConfigInput{MCC: "310", MNC: "280"})
	if fresh.IMSRegisterTemplate.StrictSecurityServerOffer == nil || !*fresh.IMSRegisterTemplate.StrictSecurityServerOffer {
		t.Fatal("mutating a resolved strict-offer setting changed the embedded preset")
	}
}

func TestEmbeddedStrictSecurityServerOfferPresetsMatchExtractedRegistry(t *testing.T) {
	ClearCarrierOverrides()
	t.Cleanup(ClearCarrierOverrides)

	strictPLMNs := []EffectiveCarrierConfigInput{
		{MCC: "310", MNC: "280"},
		{MCC: "310", MNC: "410"},
		{MCC: "234", MNC: "020"},
		{MCC: "234", MNC: "10"},
		{MCC: "262", MNC: "03"},
		{MCC: "262", MNC: "07"},
		{MCC: "204", MNC: "04"},
	}
	for _, plmn := range strictPLMNs {
		cfg := ResolveEffectiveCarrierConfig(plmn)
		if cfg.IMSRegisterTemplate.StrictSecurityServerOffer == nil || !*cfg.IMSRegisterTemplate.StrictSecurityServerOffer {
			t.Errorf("%s/%s StrictSecurityServerOffer = %v, want explicit true", plmn.MCC, plmn.MNC, cfg.IMSRegisterTemplate.StrictSecurityServerOffer)
		}
	}

	unsetPLMNs := []EffectiveCarrierConfigInput{
		{MCC: "310", MNC: "240"},
		{MCC: "310", MNC: "260"},
		{MCC: "454", MNC: "003"},
		{MCC: "454", MNC: "000"},
		{MCC: "234", MNC: "33"},
		{MCC: "530", MNC: "05"},
		{MCC: "530", MNC: "24"},
	}
	for _, plmn := range unsetPLMNs {
		cfg := ResolveEffectiveCarrierConfig(plmn)
		if cfg.IMSRegisterTemplate.StrictSecurityServerOffer != nil {
			t.Errorf("%s/%s StrictSecurityServerOffer = %v, want unset", plmn.MCC, plmn.MNC, *cfg.IMSRegisterTemplate.StrictSecurityServerOffer)
		}
	}
}

func TestResolveEffectiveCarrierConfigNormalizesMNCToThreeDigits(t *testing.T) {
	ClearCarrierOverrides()
	cfg := ResolveEffectiveCarrierConfig(EffectiveCarrierConfigInput{MCC: "234", MNC: "20"})
	if cfg.PresetID != "three_uk_234020" {
		t.Fatalf("PresetID = %q, want three_uk_234020", cfg.PresetID)
	}
	if cfg.MNC != "020" {
		t.Fatalf("MNC = %q, want 020", cfg.MNC)
	}
}

func TestResolveVodafoneDEHasNoBuiltinPreset(t *testing.T) {
	ClearCarrierOverrides()
	cfg := ResolveEffectiveCarrierConfig(EffectiveCarrierConfigInput{MCC: "262", MNC: "02"})
	if cfg.PresetID != "" || cfg.IMSRegisterTemplate.ID != "" {
		t.Fatalf("Vodafone DE must use the unpreset defaults: %+v", cfg)
	}
}

func TestLoadCarrierOverridesMergesWithEmbeddedPreset(t *testing.T) {
	ClearCarrierOverrides()
	t.Cleanup(ClearCarrierOverrides)

	path := filepath.Join(t.TempDir(), "carrier_overrides.yaml")
	body := []byte(`
carrier_overrides:
  "310/280":
    custom_epdg: override.example.net
    dpd_interval_seconds: 42
    esp_proposals:
      - aes256-sha512
    ims_register_template:
      sms_routing_method: ip_sm_gw
      sms_routing_gw: sip:sms-gw.example.net
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write override: %v", err)
	}
	result, err := LoadCarrierOverrides(path)
	if err != nil {
		t.Fatalf("LoadCarrierOverrides: %v", err)
	}
	if result.Missing || result.Count != 1 {
		t.Fatalf("LoadResult = %+v, want count=1 missing=false", result)
	}
	cfg := ResolveEffectiveCarrierConfig(EffectiveCarrierConfigInput{MCC: "310", MNC: "280"})
	if cfg.CustomEPDG != "override.example.net" {
		t.Fatalf("CustomEPDG = %q, want override", cfg.CustomEPDG)
	}
	if cfg.DPDIntervalSeconds != 42 {
		t.Fatalf("DPDIntervalSeconds = %d, want 42", cfg.DPDIntervalSeconds)
	}
	if len(cfg.ESPProposals) != 1 || cfg.ESPProposals[0] != "aes256-sha512" {
		t.Fatalf("ESPProposals = %#v, want override", cfg.ESPProposals)
	}
	if cfg.E911.Provider != "att_entitlement" {
		t.Fatalf("base E911 provider was not preserved: %+v", cfg.E911)
	}
	if cfg.IMSRegisterTemplate.SMSRoutingMethod != "ip_sm_gw" || cfg.IMSRegisterTemplate.SMSRoutingGW != "sip:sms-gw.example.net" {
		t.Fatalf("SMS routing override not merged: %+v", cfg.IMSRegisterTemplate)
	}
}

func TestCarrierOverrideCanDisableStrictSecurityServerOffer(t *testing.T) {
	ClearCarrierOverrides()
	t.Cleanup(ClearCarrierOverrides)

	path := filepath.Join(t.TempDir(), "carrier_overrides.yaml")
	body := []byte(`
carrier_overrides:
  "310/280":
    ims_register_template:
      strict_security_server_offer: false
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write override: %v", err)
	}
	if _, err := LoadCarrierOverrides(path); err != nil {
		t.Fatalf("LoadCarrierOverrides: %v", err)
	}
	cfg := ResolveEffectiveCarrierConfig(EffectiveCarrierConfigInput{MCC: "310", MNC: "280"})
	if cfg.IMSRegisterTemplate.StrictSecurityServerOffer == nil || *cfg.IMSRegisterTemplate.StrictSecurityServerOffer {
		t.Fatalf("StrictSecurityServerOffer = %v, want explicit false", cfg.IMSRegisterTemplate.StrictSecurityServerOffer)
	}
}
