package carrier

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveEffectiveCarrierConfigContainsOnlyCarrierDifferences(t *testing.T) {
	ClearCarrierOverrides()
	cfg := ResolveEffectiveCarrierConfig(EffectiveCarrierConfigInput{MCC: "262", MNC: "03"})
	if cfg.PresetID != "O2_de_26203" {
		t.Fatalf("PresetID = %q, want O2_de_26203", cfg.PresetID)
	}
	if cfg.CustomEPDG != "" || cfg.DeviceModel != "" {
		t.Fatalf("standard ePDG or default device profile leaked into O2 differences: %+v", cfg)
	}
	if cfg.NATKeepaliveSeconds != 0 || cfg.DPDIntervalSeconds != 0 {
		t.Fatalf("unproven O2 maintenance values leaked into the preset: %+v", cfg)
	}
	if len(cfg.IKEProposals) != 1 || cfg.IKEProposals[0] != "aes256-sha256-prfsha1-modp2048" {
		t.Fatalf("unexpected IKE proposals: %#v", cfg.IKEProposals)
	}
	if cfg.IMSRegister.EnableInitialRejectFallback == nil || !*cfg.IMSRegister.EnableInitialRejectFallback {
		t.Fatalf("EnableInitialRejectFallback = %v, want explicit true", cfg.IMSRegister.EnableInitialRejectFallback)
	}
	if cfg.IMSRegister.StrictSecurityServerOffer != nil || cfg.IMSRegister.IncludePANIOnBootstrap != nil {
		t.Fatalf("common IMS defaults leaked into O2 differences: %+v", cfg.IMSRegister)
	}
}

func TestEmbeddedPresetsOnlyContainEvidenceBackedProfiles(t *testing.T) {
	ClearCarrierOverrides()
	t.Cleanup(ClearCarrierOverrides)

	presets, err := loadBuiltinPresets()
	if err != nil {
		t.Fatalf("loadBuiltinPresets: %v", err)
	}
	want := map[string]string{
		"234/010": "giffgaff_23410",
		"262/003": "O2_de_26203",
	}
	if len(presets) != len(want) {
		t.Fatalf("embedded preset count = %d, want %d: %#v", len(presets), len(want), presets)
	}
	for key, wantID := range want {
		preset, ok := presets[key]
		if !ok {
			t.Errorf("promoted preset %s is missing", key)
			continue
		}
		if preset.ID == nil || *preset.ID != wantID {
			t.Errorf("%s ID = %v, want %q", key, preset.ID, wantID)
		}
		if preset.IMSRegister != nil && (preset.IMSRegister.StrictSecurityServerOffer != nil || preset.IMSRegister.IncludePANIOnBootstrap != nil) {
			t.Errorf("%s duplicates common IMS defaults: %+v", key, preset.IMSRegister)
		}
	}
}

func TestEmbeddedPresetRequiresAnActualDifference(t *testing.T) {
	id := "metadata_only"
	tests := []carrierPreset{
		{MCC: "001", MNC: "01", ID: &id, E911: &e911PolicyPatch{}},
		{MCC: "001", MNC: "01", ID: &id, IMSRegister: &IMSRegisterOverrides{}},
		{MCC: "001", MNC: "01", ID: &id, IMSRegister: &IMSRegisterOverrides{RegisterPolicy: &IMSRegisterPolicyOverrides{}}},
	}
	for _, preset := range tests {
		if err := addPreset(make(map[string]carrierPreset), preset, true); err == nil {
			t.Fatalf("no-op preset was accepted: %+v", preset)
		}
	}
}

func TestResolveEffectiveCarrierConfigNormalizesMNCToThreeDigits(t *testing.T) {
	ClearCarrierOverrides()
	cfg := ResolveEffectiveCarrierConfig(EffectiveCarrierConfigInput{MCC: "262", MNC: "3"})
	if cfg.PresetID != "O2_de_26203" {
		t.Fatalf("PresetID = %q, want O2_de_26203", cfg.PresetID)
	}
	if cfg.MNC != "003" {
		t.Fatalf("MNC = %q, want 003", cfg.MNC)
	}
}

func TestGiffgaffUsesDefaultReauthenticationPolicy(t *testing.T) {
	ClearCarrierOverrides()
	cfg := ResolveEffectiveCarrierConfig(EffectiveCarrierConfigInput{MCC: "234", MNC: "10"})
	if cfg.PresetID != "giffgaff_23410" {
		t.Fatalf("PresetID = %q, want giffgaff_23410", cfg.PresetID)
	}
	if cfg.ReauthIntervalSeconds != 0 {
		t.Fatalf("ReauthIntervalSeconds = %d, want default policy", cfg.ReauthIntervalSeconds)
	}
	if cfg.DeviceModel != "" || cfg.IMSRegister.HasOverrides() {
		t.Fatalf("unproven giffgaff IMS/device values leaked into the preset: %+v", cfg)
	}
}

func TestResolveVodafoneDEHasNoBuiltinPreset(t *testing.T) {
	ClearCarrierOverrides()
	cfg := ResolveEffectiveCarrierConfig(EffectiveCarrierConfigInput{MCC: "262", MNC: "02"})
	if cfg.PresetID != "" || cfg.IMSRegister.HasOverrides() {
		t.Fatalf("Vodafone DE must start from the common defaults: %+v", cfg)
	}
}

func TestLoadCarrierOverridesMergesWithEmbeddedPreset(t *testing.T) {
	ClearCarrierOverrides()
	t.Cleanup(ClearCarrierOverrides)

	path := filepath.Join(t.TempDir(), "carrier_overrides.yaml")
	body := []byte(`
carrier_overrides:
  "262/03":
    custom_epdg: override.example.net
    dpd_interval_seconds: 42
    esp_proposals:
      - aes256-sha512
    ims_register:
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
	cfg := ResolveEffectiveCarrierConfig(EffectiveCarrierConfigInput{MCC: "262", MNC: "03"})
	if cfg.CustomEPDG != "override.example.net" || cfg.DPDIntervalSeconds != 42 {
		t.Fatalf("top-level override not applied: %+v", cfg)
	}
	if len(cfg.IKEProposals) != 1 || cfg.IKEProposals[0] != "aes256-sha256-prfsha1-modp2048" {
		t.Fatalf("base O2 crypto difference was not preserved: %+v", cfg)
	}
	if len(cfg.ESPProposals) != 1 || cfg.ESPProposals[0] != "aes256-sha512" {
		t.Fatalf("ESPProposals = %#v, want override", cfg.ESPProposals)
	}
	if stringValue(cfg.IMSRegister.SMSRoutingMethod) != "ip_sm_gw" || stringValue(cfg.IMSRegister.SMSRoutingGW) != "sip:sms-gw.example.net" {
		t.Fatalf("SMS routing override not merged: %+v", cfg.IMSRegister)
	}
}

func TestCarrierOverrideCanClearEarlierValues(t *testing.T) {
	ClearCarrierOverrides()
	t.Cleanup(ClearCarrierOverrides)

	path := filepath.Join(t.TempDir(), "carrier_overrides.yaml")
	body := []byte(`
carrier_overrides:
  "262/03":
    dpd_interval_seconds: 0
    ike_proposals: []
    ims_register:
      enable_initial_reject_fallback: false
      strict_security_server_offer: false
      contact_param_order: []
      register_policy:
        temporary_retry_seconds: 0
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write override: %v", err)
	}
	if _, err := LoadCarrierOverrides(path); err != nil {
		t.Fatalf("LoadCarrierOverrides: %v", err)
	}
	cfg := ResolveEffectiveCarrierConfig(EffectiveCarrierConfigInput{MCC: "262", MNC: "03"})
	if cfg.DPDIntervalSeconds != 0 || len(cfg.IKEProposals) != 0 {
		t.Fatalf("zero/empty override did not clear base values: %+v", cfg)
	}
	if cfg.IMSRegister.EnableInitialRejectFallback == nil || *cfg.IMSRegister.EnableInitialRejectFallback {
		t.Fatalf("EnableInitialRejectFallback = %v, want explicit false", cfg.IMSRegister.EnableInitialRejectFallback)
	}
	if cfg.IMSRegister.StrictSecurityServerOffer == nil || *cfg.IMSRegister.StrictSecurityServerOffer {
		t.Fatalf("StrictSecurityServerOffer = %v, want explicit false", cfg.IMSRegister.StrictSecurityServerOffer)
	}
	if cfg.IMSRegister.ContactParamOrder == nil || len(cfg.IMSRegister.ContactParamOrder) != 0 {
		t.Fatalf("ContactParamOrder = %#v, want explicit empty", cfg.IMSRegister.ContactParamOrder)
	}
	if cfg.IMSRegister.RegisterPolicy == nil || cfg.IMSRegister.RegisterPolicy.TemporaryRetrySeconds == nil || *cfg.IMSRegister.RegisterPolicy.TemporaryRetrySeconds != 0 {
		t.Fatalf("TemporaryRetrySeconds was not explicitly cleared: %+v", cfg.IMSRegister.RegisterPolicy)
	}
}

func TestCarrierOverrideRejectsUnknownField(t *testing.T) {
	_, _, err := parseOverridePresets([]byte(`
carrier_overrides:
  "262/03":
    dpd_interval_second: 42
`))
	if err == nil {
		t.Fatal("unknown YAML field was silently accepted")
	}
}

func TestCarrierOverrideRejectsEmbeddedRegistryShape(t *testing.T) {
	_, _, err := parseOverridePresets([]byte(`
presets:
  - mcc: "262"
    mnc: "03"
    id: invalid_override
    dpd_interval_seconds: 42
`))
	if err == nil {
		t.Fatal("presets root was accepted in an override file")
	}
}

func TestCarrierOverrideRejectsEmptyEmbeddedRegistryShape(t *testing.T) {
	_, _, err := parseOverridePresets([]byte("presets: []\n"))
	if err == nil {
		t.Fatal("empty presets root was accepted in an override file")
	}
}

func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
