package carrier

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

const defaultCarrierOverridesPath = "config/carrier_overrides.yaml"

//go:embed presets.yaml
var builtinPresetsYAML []byte

type EffectiveCarrierConfigInput struct {
	MCC string
	MNC string
}

type E911Policy struct {
	Enabled            bool   `yaml:"enabled"`
	Provider           string `yaml:"provider"`
	EntitlementURL     string `yaml:"entitlement_url"`
	WebsheetHostPolicy string `yaml:"websheet_host_policy"`
}

type IPSec3GPPSecurityMechanism struct {
	Alg  string `yaml:"alg"`
	EAlg string `yaml:"ealg"`
	Prot string `yaml:"prot"`
	Mode string `yaml:"mode"`
}

type IMSRegisterPolicy struct {
	ID                               string `yaml:"id"`
	TemporaryStatusCodes             []int  `yaml:"temporary_status_codes"`
	ForbiddenStatusCodes             []int  `yaml:"forbidden_status_codes"`
	InitialRejectFallbackStatusCodes []int  `yaml:"initial_reject_fallback_status_codes"`
	TemporaryRetrySeconds            int    `yaml:"temporary_retry_seconds"`
}

type IMSRegisterTemplate struct {
	ID                          string                       `yaml:"id"`
	SupportedHeader             string                       `yaml:"supported_header"`
	AllowHeader                 string                       `yaml:"allow_header"`
	ICSIRef                     string                       `yaml:"icsi_ref"`
	SMSRoutingMethod            string                       `yaml:"sms_routing_method"`
	SMSRoutingGW                string                       `yaml:"sms_routing_gw"`
	ContactAccessType           string                       `yaml:"contact_access_type"`
	ContactUserMode             string                       `yaml:"contact_user_mode"`
	ExpiresSeconds              int                          `yaml:"expires_seconds"`
	RegisterRouteMode           string                       `yaml:"register_route_mode"`
	SecAgreeMode                string                       `yaml:"sec_agree_mode"`
	SecurityClientMechanisms    []IPSec3GPPSecurityMechanism `yaml:"security_client_mechanisms"`
	ContactParamOrder           []string                     `yaml:"contact_param_order"`
	IncludePANIAuthenticated    bool                         `yaml:"include_pani_authenticated"`
	EnableInitialRejectFallback bool                         `yaml:"enable_initial_reject_fallback"`
	UsePlainDigestPlaceholder   bool                         `yaml:"use_plain_digest_placeholder"`
	StrictSecurityServerOffer   *bool                        `yaml:"strict_security_server_offer"`
	RegisterPolicy              IMSRegisterPolicy            `yaml:"register_policy"`
}

type EffectiveCarrierConfig struct {
	MCC                   string              `yaml:"mcc"`
	MNC                   string              `yaml:"mnc"`
	PresetID              string              `yaml:"id"`
	E911                  E911Policy          `yaml:"e911"`
	CustomEPDG            string              `yaml:"custom_epdg"`
	APN                   string              `yaml:"apn"`
	IPStack               string              `yaml:"ip_stack"`
	AKAChallengeMode      string              `yaml:"aka_challenge_mode"`
	IMSIdentitySource     string              `yaml:"ims_identity_source"`
	IMSDomain             string              `yaml:"ims_domain"`
	IMSRealm              string              `yaml:"ims_realm"`
	DeviceModel           string              `yaml:"device_model"`
	DPDIntervalSeconds    int                 `yaml:"dpd_interval_seconds"`
	NATKeepaliveSeconds   int                 `yaml:"nat_keepalive_seconds"`
	ReauthIntervalSeconds int                 `yaml:"reauth_interval_seconds"`
	IKEProposals          []string            `yaml:"ike_proposals"`
	ESPProposals          []string            `yaml:"esp_proposals"`
	IMSRegisterTemplate   IMSRegisterTemplate `yaml:"ims_register_template"`
}

type LoadResult struct {
	Path    string
	Missing bool
	Count   int
}

type carrierRegistryFile struct {
	Presets          []EffectiveCarrierConfig          `yaml:"presets"`
	CarrierOverrides map[string]EffectiveCarrierConfig `yaml:"carrier_overrides"`
}

var (
	builtinOnce    sync.Once
	builtinPresets map[string]EffectiveCarrierConfig
	builtinErr     error

	overridesMu     sync.RWMutex
	overridePresets map[string]EffectiveCarrierConfig
	overrideLoaded  int
)

func ResolveEffectiveCarrierConfig(in EffectiveCarrierConfigInput) EffectiveCarrierConfig {
	mcc := normalizeMCC(in.MCC)
	mnc := normalizeMNC(in.MNC)
	key := carrierKey(mcc, mnc)

	cfg := EffectiveCarrierConfig{
		MCC: mcc,
		MNC: mnc,
	}
	if presets, err := loadBuiltinPresets(); err == nil {
		if preset, ok := presets[key]; ok {
			cfg = cloneConfig(preset)
		}
	}

	overridesMu.RLock()
	override, ok := overridePresets[key]
	overridesMu.RUnlock()
	if ok {
		cfg.MergeFromPreset(override)
	}

	cfg.MCC = mcc
	cfg.MNC = mnc
	return cfg
}

func LoadCarrierOverrides(path string) (LoadResult, error) {
	if strings.TrimSpace(path) == "" {
		path = defaultCarrierOverridesPath
	}
	result := LoadResult{Path: path}
	body, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			result.Missing = true
			overridesMu.Lock()
			overridePresets = nil
			overrideLoaded = 0
			overridesMu.Unlock()
			return result, nil
		}
		return result, err
	}

	presets, count, err := parseOverridePresets(body)
	if err != nil {
		return result, err
	}
	overridesMu.Lock()
	overridePresets = presets
	overrideLoaded = count
	overridesMu.Unlock()
	result.Count = count
	return result, nil
}

func ClearCarrierOverrides() {
	overridesMu.Lock()
	overridePresets = nil
	overrideLoaded = 0
	overridesMu.Unlock()
}

func (c *EffectiveCarrierConfig) MergeFromPreset(p EffectiveCarrierConfig) {
	if c == nil {
		return
	}
	if p.PresetID != "" {
		c.PresetID = p.PresetID
	}
	if hasE911Policy(p.E911) {
		c.E911 = p.E911
	}
	if p.CustomEPDG != "" {
		c.CustomEPDG = p.CustomEPDG
	}
	if p.APN != "" {
		c.APN = p.APN
	}
	if p.IPStack != "" {
		c.IPStack = p.IPStack
	}
	if p.AKAChallengeMode != "" {
		c.AKAChallengeMode = p.AKAChallengeMode
	}
	if p.IMSIdentitySource != "" {
		c.IMSIdentitySource = p.IMSIdentitySource
	}
	if p.IMSDomain != "" {
		c.IMSDomain = p.IMSDomain
	}
	if p.IMSRealm != "" {
		c.IMSRealm = p.IMSRealm
	}
	if p.DeviceModel != "" {
		c.DeviceModel = p.DeviceModel
	}
	if p.DPDIntervalSeconds != 0 {
		c.DPDIntervalSeconds = p.DPDIntervalSeconds
	}
	if p.NATKeepaliveSeconds != 0 {
		c.NATKeepaliveSeconds = p.NATKeepaliveSeconds
	}
	if p.ReauthIntervalSeconds != 0 {
		c.ReauthIntervalSeconds = p.ReauthIntervalSeconds
	}
	if len(p.IKEProposals) > 0 {
		c.IKEProposals = append([]string(nil), p.IKEProposals...)
	}
	if len(p.ESPProposals) > 0 {
		c.ESPProposals = append([]string(nil), p.ESPProposals...)
	}
	mergeIMSRegisterTemplate(&c.IMSRegisterTemplate, p.IMSRegisterTemplate)
}

func IsVoWiFiBlockedMCC(mcc string) bool {
	switch normalizeMCC(mcc) {
	case "460":
		return true
	default:
		return false
	}
}

type VoWiFiBlockedMCCError struct {
	MCC string
}

func (e *VoWiFiBlockedMCCError) Error() string {
	mcc := normalizeMCC(e.MCC)
	if mcc == "" {
		return "vowifi blocked by carrier policy"
	}
	return fmt.Sprintf("vowifi blocked by carrier policy: mcc %s", mcc)
}

func NewVoWiFiBlockedMCCError(mcc string) error {
	return &VoWiFiBlockedMCCError{MCC: normalizeMCC(mcc)}
}

func IsVoWiFiPolicyBlockedError(err error) bool {
	var target *VoWiFiBlockedMCCError
	return errors.As(err, &target)
}

func loadBuiltinPresets() (map[string]EffectiveCarrierConfig, error) {
	builtinOnce.Do(func() {
		var file carrierRegistryFile
		if err := yaml.Unmarshal(builtinPresetsYAML, &file); err != nil {
			builtinErr = fmt.Errorf("parse embedded carrier presets: %w", err)
			return
		}
		builtinPresets = presetsFromList(file.Presets)
	})
	return builtinPresets, builtinErr
}

func parseOverridePresets(body []byte) (map[string]EffectiveCarrierConfig, int, error) {
	var file carrierRegistryFile
	if err := yaml.Unmarshal(body, &file); err != nil {
		return nil, 0, err
	}
	// Overrides are expressed exclusively under the `carrier_overrides:` map
	// (PLMN key -> partial EffectiveCarrierConfig). A `presets:` list in an
	// override file is not honored; it is the shape of the embedded registry,
	// not of user overrides. Mirrors the reference binary.
	presets := make(map[string]EffectiveCarrierConfig, len(file.CarrierOverrides))
	for key, preset := range file.CarrierOverrides {
		mcc, mnc := preset.MCC, preset.MNC
		if mcc == "" || mnc == "" {
			kmcc, kmnc := parseCarrierKey(key)
			if mcc == "" {
				mcc = kmcc
			}
			if mnc == "" {
				mnc = kmnc
			}
		}
		preset.MCC = mcc
		preset.MNC = mnc
		addPreset(presets, preset)
	}
	return presets, len(presets), nil
}

func presetsFromList(list []EffectiveCarrierConfig) map[string]EffectiveCarrierConfig {
	out := make(map[string]EffectiveCarrierConfig, len(list))
	for _, preset := range list {
		addPreset(out, preset)
	}
	return out
}

func addPreset(out map[string]EffectiveCarrierConfig, preset EffectiveCarrierConfig) {
	mcc := normalizeMCC(preset.MCC)
	mnc := normalizeMNC(preset.MNC)
	if mcc == "" || mnc == "" {
		return
	}
	preset.MCC = mcc
	preset.MNC = mnc
	preset.IKEProposals = append([]string(nil), preset.IKEProposals...)
	preset.ESPProposals = append([]string(nil), preset.ESPProposals...)
	preset.IMSRegisterTemplate.SecurityClientMechanisms = append([]IPSec3GPPSecurityMechanism(nil), preset.IMSRegisterTemplate.SecurityClientMechanisms...)
	preset.IMSRegisterTemplate.ContactParamOrder = append([]string(nil), preset.IMSRegisterTemplate.ContactParamOrder...)
	preset.IMSRegisterTemplate.StrictSecurityServerOffer = cloneBool(preset.IMSRegisterTemplate.StrictSecurityServerOffer)
	preset.IMSRegisterTemplate.RegisterPolicy.TemporaryStatusCodes = append([]int(nil), preset.IMSRegisterTemplate.RegisterPolicy.TemporaryStatusCodes...)
	preset.IMSRegisterTemplate.RegisterPolicy.ForbiddenStatusCodes = append([]int(nil), preset.IMSRegisterTemplate.RegisterPolicy.ForbiddenStatusCodes...)
	preset.IMSRegisterTemplate.RegisterPolicy.InitialRejectFallbackStatusCodes = append([]int(nil), preset.IMSRegisterTemplate.RegisterPolicy.InitialRejectFallbackStatusCodes...)
	out[carrierKey(mcc, mnc)] = preset
}

func parseCarrierKey(key string) (string, string) {
	key = strings.TrimSpace(key)
	for _, sep := range []string{"/", "-", "_", ":"} {
		parts := strings.Split(key, sep)
		if len(parts) == 2 {
			return normalizeMCC(parts[0]), normalizeMNC(parts[1])
		}
	}
	digits := onlyDigits(key)
	if len(digits) >= 5 {
		return normalizeMCC(digits[:3]), normalizeMNC(digits[3:])
	}
	return "", ""
}

func normalizeMCC(s string) string {
	s = onlyDigits(s)
	if len(s) > 3 {
		return s[:3]
	}
	if s == "" {
		return ""
	}
	if len(s) < 3 {
		return strings.Repeat("0", 3-len(s)) + s
	}
	return s
}

func normalizeMNC(s string) string {
	s = onlyDigits(s)
	if len(s) > 3 {
		return s[:3]
	}
	if s == "" {
		return ""
	}
	if len(s) < 3 {
		return strings.Repeat("0", 3-len(s)) + s
	}
	return s
}

func onlyDigits(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func carrierKey(mcc, mnc string) string {
	if mcc == "" || mnc == "" {
		return ""
	}
	return mcc + "/" + mnc
}

func hasE911Policy(p E911Policy) bool {
	return p.Enabled || p.Provider != "" || p.EntitlementURL != "" || p.WebsheetHostPolicy != ""
}

func mergeIMSRegisterTemplate(dst *IMSRegisterTemplate, src IMSRegisterTemplate) {
	if dst == nil {
		return
	}
	if src.ID != "" {
		dst.ID = src.ID
	}
	if src.SupportedHeader != "" {
		dst.SupportedHeader = src.SupportedHeader
	}
	if src.AllowHeader != "" {
		dst.AllowHeader = src.AllowHeader
	}
	if src.ICSIRef != "" {
		dst.ICSIRef = src.ICSIRef
	}
	if src.SMSRoutingMethod != "" {
		dst.SMSRoutingMethod = src.SMSRoutingMethod
	}
	if src.SMSRoutingGW != "" {
		dst.SMSRoutingGW = src.SMSRoutingGW
	}
	if src.ContactAccessType != "" {
		dst.ContactAccessType = src.ContactAccessType
	}
	if src.ContactUserMode != "" {
		dst.ContactUserMode = src.ContactUserMode
	}
	if src.ExpiresSeconds != 0 {
		dst.ExpiresSeconds = src.ExpiresSeconds
	}
	if src.RegisterRouteMode != "" {
		dst.RegisterRouteMode = src.RegisterRouteMode
	}
	if src.SecAgreeMode != "" {
		dst.SecAgreeMode = src.SecAgreeMode
	}
	if len(src.SecurityClientMechanisms) > 0 {
		dst.SecurityClientMechanisms = append([]IPSec3GPPSecurityMechanism(nil), src.SecurityClientMechanisms...)
	}
	if len(src.ContactParamOrder) > 0 {
		dst.ContactParamOrder = append([]string(nil), src.ContactParamOrder...)
	}
	if src.IncludePANIAuthenticated {
		dst.IncludePANIAuthenticated = true
	}
	if src.EnableInitialRejectFallback {
		dst.EnableInitialRejectFallback = true
	}
	if src.UsePlainDigestPlaceholder {
		dst.UsePlainDigestPlaceholder = true
	}
	if src.StrictSecurityServerOffer != nil {
		dst.StrictSecurityServerOffer = cloneBool(src.StrictSecurityServerOffer)
	}
	mergeIMSRegisterPolicy(&dst.RegisterPolicy, src.RegisterPolicy)
}

func mergeIMSRegisterPolicy(dst *IMSRegisterPolicy, src IMSRegisterPolicy) {
	if dst == nil {
		return
	}
	if src.ID != "" {
		dst.ID = src.ID
	}
	if len(src.TemporaryStatusCodes) > 0 {
		dst.TemporaryStatusCodes = append([]int(nil), src.TemporaryStatusCodes...)
	}
	if len(src.ForbiddenStatusCodes) > 0 {
		dst.ForbiddenStatusCodes = append([]int(nil), src.ForbiddenStatusCodes...)
	}
	if len(src.InitialRejectFallbackStatusCodes) > 0 {
		dst.InitialRejectFallbackStatusCodes = append([]int(nil), src.InitialRejectFallbackStatusCodes...)
	}
	if src.TemporaryRetrySeconds != 0 {
		dst.TemporaryRetrySeconds = src.TemporaryRetrySeconds
	}
}

func cloneConfig(in EffectiveCarrierConfig) EffectiveCarrierConfig {
	out := in
	out.IKEProposals = append([]string(nil), in.IKEProposals...)
	out.ESPProposals = append([]string(nil), in.ESPProposals...)
	out.IMSRegisterTemplate.SecurityClientMechanisms = append([]IPSec3GPPSecurityMechanism(nil), in.IMSRegisterTemplate.SecurityClientMechanisms...)
	out.IMSRegisterTemplate.ContactParamOrder = append([]string(nil), in.IMSRegisterTemplate.ContactParamOrder...)
	out.IMSRegisterTemplate.StrictSecurityServerOffer = cloneBool(in.IMSRegisterTemplate.StrictSecurityServerOffer)
	out.IMSRegisterTemplate.RegisterPolicy.TemporaryStatusCodes = append([]int(nil), in.IMSRegisterTemplate.RegisterPolicy.TemporaryStatusCodes...)
	out.IMSRegisterTemplate.RegisterPolicy.ForbiddenStatusCodes = append([]int(nil), in.IMSRegisterTemplate.RegisterPolicy.ForbiddenStatusCodes...)
	out.IMSRegisterTemplate.RegisterPolicy.InitialRejectFallbackStatusCodes = append([]int(nil), in.IMSRegisterTemplate.RegisterPolicy.InitialRejectFallbackStatusCodes...)
	return out
}

func cloneBool(in *bool) *bool {
	if in == nil {
		return nil
	}
	out := *in
	return &out
}
