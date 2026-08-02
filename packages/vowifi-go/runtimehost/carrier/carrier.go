package carrier

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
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
	Enabled  bool
	Provider string
}

type IPSec3GPPSecurityMechanism struct {
	Alg  string `yaml:"alg"`
	EAlg string `yaml:"ealg"`
	Prot string `yaml:"prot"`
	Mode string `yaml:"mode"`
}

// IMSRegisterPolicyOverrides contains only carrier-specific deviations from the
// common REGISTER retry policy. Nil slices and pointers mean "use the common
// default"; an explicitly empty slice or zero value clears an earlier override.
type IMSRegisterPolicyOverrides struct {
	TemporaryStatusCodes             []int `yaml:"temporary_status_codes"`
	ForbiddenStatusCodes             []int `yaml:"forbidden_status_codes"`
	InitialRejectFallbackStatusCodes []int `yaml:"initial_reject_fallback_status_codes"`
	TemporaryRetrySeconds            *int  `yaml:"temporary_retry_seconds"`
}

func (o IMSRegisterPolicyOverrides) HasOverrides() bool {
	return o.TemporaryStatusCodes != nil || o.ForbiddenStatusCodes != nil ||
		o.InitialRejectFallbackStatusCodes != nil || o.TemporaryRetrySeconds != nil
}

// IMSRegisterOverrides is a delta applied on top of the single common IMS
// REGISTER profile. It deliberately has no ID: preset IDs are metadata and must
// never select a second hidden set of defaults.
type IMSRegisterOverrides struct {
	SupportedHeader             *string                      `yaml:"supported_header"`
	AllowHeader                 *string                      `yaml:"allow_header"`
	ICSIRef                     *string                      `yaml:"icsi_ref"`
	SMSRoutingMethod            *string                      `yaml:"sms_routing_method"`
	SMSRoutingGW                *string                      `yaml:"sms_routing_gw"`
	ContactAccessType           *string                      `yaml:"contact_access_type"`
	ContactUserMode             *string                      `yaml:"contact_user_mode"`
	ExpiresSeconds              *int                         `yaml:"expires_seconds"`
	RegisterRouteMode           *string                      `yaml:"register_route_mode"`
	SecAgreeMode                *string                      `yaml:"sec_agree_mode"`
	SecurityClientMechanisms    []IPSec3GPPSecurityMechanism `yaml:"security_client_mechanisms"`
	ContactParamOrder           []string                     `yaml:"contact_param_order"`
	IncludePANIOnBootstrap      *bool                        `yaml:"include_pani_on_bootstrap"`
	EnableInitialRejectFallback *bool                        `yaml:"enable_initial_reject_fallback"`
	UsePlainDigestPlaceholder   *bool                        `yaml:"use_plain_digest_placeholder"`
	StrictSecurityServerOffer   *bool                        `yaml:"strict_security_server_offer"`
	RegisterPolicy              *IMSRegisterPolicyOverrides  `yaml:"register_policy"`
}

func (o IMSRegisterOverrides) HasOverrides() bool {
	return o.SupportedHeader != nil || o.AllowHeader != nil || o.ICSIRef != nil ||
		o.SMSRoutingMethod != nil || o.SMSRoutingGW != nil || o.ContactAccessType != nil ||
		o.ContactUserMode != nil || o.ExpiresSeconds != nil || o.RegisterRouteMode != nil ||
		o.SecAgreeMode != nil || o.SecurityClientMechanisms != nil || o.ContactParamOrder != nil ||
		o.IncludePANIOnBootstrap != nil || o.EnableInitialRejectFallback != nil ||
		o.UsePlainDigestPlaceholder != nil || o.StrictSecurityServerOffer != nil ||
		(o.RegisterPolicy != nil && o.RegisterPolicy.HasOverrides())
}

type EffectiveCarrierConfig struct {
	MCC                   string
	MNC                   string
	PresetID              string
	E911                  E911Policy
	CustomEPDG            string
	APN                   string
	IPStack               string
	AKAChallengeMode      string
	IMSIdentitySource     string
	IMSDomain             string
	DeviceModel           string
	DPDIntervalSeconds    int
	NATKeepaliveSeconds   int
	ReauthIntervalSeconds int
	IKEProposals          []string
	ESPProposals          []string
	IMSRegister           IMSRegisterOverrides
}

type e911PolicyPatch struct {
	Enabled  *bool   `yaml:"enabled"`
	Provider *string `yaml:"provider"`
}

// carrierPreset is the presence-aware YAML shape. It is intentionally distinct
// from EffectiveCarrierConfig: presets are partial patches, while runtime code
// consumes concrete effective values.
type carrierPreset struct {
	MCC                   string                `yaml:"mcc"`
	MNC                   string                `yaml:"mnc"`
	ID                    *string               `yaml:"id"`
	E911                  *e911PolicyPatch      `yaml:"e911"`
	CustomEPDG            *string               `yaml:"custom_epdg"`
	APN                   *string               `yaml:"apn"`
	IPStack               *string               `yaml:"ip_stack"`
	AKAChallengeMode      *string               `yaml:"aka_challenge_mode"`
	IMSIdentitySource     *string               `yaml:"ims_identity_source"`
	IMSDomain             *string               `yaml:"ims_domain"`
	DeviceModel           *string               `yaml:"device_model"`
	DPDIntervalSeconds    *int                  `yaml:"dpd_interval_seconds"`
	NATKeepaliveSeconds   *int                  `yaml:"nat_keepalive_seconds"`
	ReauthIntervalSeconds *int                  `yaml:"reauth_interval_seconds"`
	IKEProposals          []string              `yaml:"ike_proposals"`
	ESPProposals          []string              `yaml:"esp_proposals"`
	IMSRegister           *IMSRegisterOverrides `yaml:"ims_register"`
}

type LoadResult struct {
	Path    string
	Missing bool
	Count   int
}

type carrierRegistryFile struct {
	Presets          *[]carrierPreset          `yaml:"presets"`
	CarrierOverrides *map[string]carrierPreset `yaml:"carrier_overrides"`
}

var (
	builtinOnce    sync.Once
	builtinPresets map[string]carrierPreset
	builtinErr     error

	overridesMu     sync.RWMutex
	overridePresets map[string]carrierPreset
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
	presets, err := loadBuiltinPresets()
	if err != nil {
		panic(err)
	}
	if preset, ok := presets[key]; ok {
		applyCarrierPreset(&cfg, preset)
	}

	overridesMu.RLock()
	override, ok := overridePresets[key]
	overridesMu.RUnlock()
	if ok {
		applyCarrierPreset(&cfg, override)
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

func loadBuiltinPresets() (map[string]carrierPreset, error) {
	builtinOnce.Do(func() {
		var file carrierRegistryFile
		if err := decodeCarrierRegistry(builtinPresetsYAML, &file); err != nil {
			builtinErr = fmt.Errorf("parse embedded carrier presets: %w", err)
			return
		}
		if file.CarrierOverrides != nil {
			builtinErr = errors.New("parse embedded carrier presets: carrier_overrides is not allowed")
			return
		}
		if file.Presets == nil {
			builtinErr = errors.New("parse embedded carrier presets: presets root is required")
			return
		}
		builtinPresets, builtinErr = presetsFromList(*file.Presets)
	})
	return builtinPresets, builtinErr
}

func parseOverridePresets(body []byte) (map[string]carrierPreset, int, error) {
	var file carrierRegistryFile
	if err := decodeCarrierRegistry(body, &file); err != nil {
		return nil, 0, err
	}
	if file.Presets != nil {
		return nil, 0, errors.New("presets is not allowed in carrier override files; use carrier_overrides")
	}
	if file.CarrierOverrides == nil {
		return nil, 0, nil
	}
	presets := make(map[string]carrierPreset, len(*file.CarrierOverrides))
	for key, preset := range *file.CarrierOverrides {
		kmcc, kmnc := parseCarrierKey(key)
		if kmcc == "" || kmnc == "" {
			return nil, 0, fmt.Errorf("invalid carrier override key %q", key)
		}
		mcc, mnc := normalizeMCC(preset.MCC), normalizeMNC(preset.MNC)
		if mcc != "" && mcc != kmcc {
			return nil, 0, fmt.Errorf("carrier override %q MCC %q does not match key", key, preset.MCC)
		}
		if mnc != "" && mnc != kmnc {
			return nil, 0, fmt.Errorf("carrier override %q MNC %q does not match key", key, preset.MNC)
		}
		preset.MCC = kmcc
		preset.MNC = kmnc
		if err := addPreset(presets, preset, false); err != nil {
			return nil, 0, err
		}
	}
	return presets, len(presets), nil
}

func decodeCarrierRegistry(body []byte, out *carrierRegistryFile) error {
	decoder := yaml.NewDecoder(bytes.NewReader(body))
	decoder.KnownFields(true)
	if err := decoder.Decode(out); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple YAML documents are not allowed")
		}
		return err
	}
	return nil
}

func presetsFromList(list []carrierPreset) (map[string]carrierPreset, error) {
	out := make(map[string]carrierPreset, len(list))
	for _, preset := range list {
		if err := addPreset(out, preset, true); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func addPreset(out map[string]carrierPreset, preset carrierPreset, requireID bool) error {
	mcc := normalizeMCC(preset.MCC)
	mnc := normalizeMNC(preset.MNC)
	if mcc == "" || mnc == "" {
		return fmt.Errorf("carrier preset requires MCC and MNC")
	}
	preset.MCC = mcc
	preset.MNC = mnc
	if preset.ID != nil {
		id := strings.TrimSpace(*preset.ID)
		preset.ID = &id
	}
	if requireID && (preset.ID == nil || *preset.ID == "") {
		return fmt.Errorf("carrier preset %s requires a non-empty id", carrierKey(mcc, mnc))
	}
	if requireID && !presetHasOverrides(preset) {
		return fmt.Errorf("carrier preset %s has no carrier-specific overrides", carrierKey(mcc, mnc))
	}
	key := carrierKey(mcc, mnc)
	if _, exists := out[key]; exists {
		return fmt.Errorf("duplicate carrier preset %s", key)
	}
	out[key] = preset
	return nil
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

func applyCarrierPreset(dst *EffectiveCarrierConfig, src carrierPreset) {
	if dst == nil {
		return
	}
	if src.ID != nil {
		dst.PresetID = strings.TrimSpace(*src.ID)
	}
	if src.E911 != nil {
		if src.E911.Enabled != nil {
			dst.E911.Enabled = *src.E911.Enabled
		}
		if src.E911.Provider != nil {
			dst.E911.Provider = strings.TrimSpace(*src.E911.Provider)
		}
	}
	applyString(&dst.CustomEPDG, src.CustomEPDG)
	applyString(&dst.APN, src.APN)
	applyString(&dst.IPStack, src.IPStack)
	applyString(&dst.AKAChallengeMode, src.AKAChallengeMode)
	applyString(&dst.IMSIdentitySource, src.IMSIdentitySource)
	applyString(&dst.IMSDomain, src.IMSDomain)
	applyString(&dst.DeviceModel, src.DeviceModel)
	applyInt(&dst.DPDIntervalSeconds, src.DPDIntervalSeconds)
	applyInt(&dst.NATKeepaliveSeconds, src.NATKeepaliveSeconds)
	applyInt(&dst.ReauthIntervalSeconds, src.ReauthIntervalSeconds)
	if src.IKEProposals != nil {
		dst.IKEProposals = cloneSlice(src.IKEProposals)
	}
	if src.ESPProposals != nil {
		dst.ESPProposals = cloneSlice(src.ESPProposals)
	}
	if src.IMSRegister != nil {
		mergeIMSRegisterOverrides(&dst.IMSRegister, *src.IMSRegister)
	}
}

func mergeIMSRegisterOverrides(dst *IMSRegisterOverrides, src IMSRegisterOverrides) {
	if dst == nil {
		return
	}
	applyStringPointer(&dst.SupportedHeader, src.SupportedHeader)
	applyStringPointer(&dst.AllowHeader, src.AllowHeader)
	applyStringPointer(&dst.ICSIRef, src.ICSIRef)
	applyStringPointer(&dst.SMSRoutingMethod, src.SMSRoutingMethod)
	applyStringPointer(&dst.SMSRoutingGW, src.SMSRoutingGW)
	applyStringPointer(&dst.ContactAccessType, src.ContactAccessType)
	applyStringPointer(&dst.ContactUserMode, src.ContactUserMode)
	applyIntPointer(&dst.ExpiresSeconds, src.ExpiresSeconds)
	applyStringPointer(&dst.RegisterRouteMode, src.RegisterRouteMode)
	applyStringPointer(&dst.SecAgreeMode, src.SecAgreeMode)
	if src.SecurityClientMechanisms != nil {
		dst.SecurityClientMechanisms = cloneSlice(src.SecurityClientMechanisms)
	}
	if src.ContactParamOrder != nil {
		dst.ContactParamOrder = cloneSlice(src.ContactParamOrder)
	}
	applyBoolPointer(&dst.IncludePANIOnBootstrap, src.IncludePANIOnBootstrap)
	applyBoolPointer(&dst.EnableInitialRejectFallback, src.EnableInitialRejectFallback)
	applyBoolPointer(&dst.UsePlainDigestPlaceholder, src.UsePlainDigestPlaceholder)
	applyBoolPointer(&dst.StrictSecurityServerOffer, src.StrictSecurityServerOffer)
	if src.RegisterPolicy != nil {
		if dst.RegisterPolicy == nil {
			dst.RegisterPolicy = &IMSRegisterPolicyOverrides{}
		}
		mergeIMSRegisterPolicyOverrides(dst.RegisterPolicy, *src.RegisterPolicy)
	}
}

func mergeIMSRegisterPolicyOverrides(dst *IMSRegisterPolicyOverrides, src IMSRegisterPolicyOverrides) {
	if dst == nil {
		return
	}
	if src.TemporaryStatusCodes != nil {
		dst.TemporaryStatusCodes = cloneSlice(src.TemporaryStatusCodes)
	}
	if src.ForbiddenStatusCodes != nil {
		dst.ForbiddenStatusCodes = cloneSlice(src.ForbiddenStatusCodes)
	}
	if src.InitialRejectFallbackStatusCodes != nil {
		dst.InitialRejectFallbackStatusCodes = cloneSlice(src.InitialRejectFallbackStatusCodes)
	}
	applyIntPointer(&dst.TemporaryRetrySeconds, src.TemporaryRetrySeconds)
}

func presetHasOverrides(p carrierPreset) bool {
	e911 := p.E911 != nil && (p.E911.Enabled != nil || p.E911.Provider != nil)
	imsRegister := p.IMSRegister != nil && p.IMSRegister.HasOverrides()
	return e911 || p.CustomEPDG != nil || p.APN != nil || p.IPStack != nil ||
		p.AKAChallengeMode != nil || p.IMSIdentitySource != nil || p.IMSDomain != nil ||
		p.DeviceModel != nil || p.DPDIntervalSeconds != nil || p.NATKeepaliveSeconds != nil ||
		p.ReauthIntervalSeconds != nil || p.IKEProposals != nil || p.ESPProposals != nil ||
		imsRegister
}

func applyString(dst *string, src *string) {
	if dst != nil && src != nil {
		*dst = strings.TrimSpace(*src)
	}
}

func applyInt(dst *int, src *int) {
	if dst != nil && src != nil {
		*dst = *src
	}
}

func applyStringPointer(dst **string, src *string) {
	if dst != nil && src != nil {
		value := strings.TrimSpace(*src)
		*dst = &value
	}
}

func applyIntPointer(dst **int, src *int) {
	if dst != nil && src != nil {
		value := *src
		*dst = &value
	}
}

func applyBoolPointer(dst **bool, src *bool) {
	if dst != nil && src != nil {
		*dst = cloneBool(src)
	}
}

func cloneSlice[T any](src []T) []T {
	if src == nil {
		return nil
	}
	return append(make([]T, 0, len(src)), src...)
}

func cloneBool(in *bool) *bool {
	if in == nil {
		return nil
	}
	out := *in
	return &out
}
