package carrier

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type EffectiveCarrierConfigInput struct {
	MCC string
	MNC string
}

type E911Policy struct {
	Enabled            bool
	Provider           string
	EntitlementURL     string
	WebsheetHostPolicy string
}

type IPSec3GPPSecurityMechanism struct {
	Alg  string
	EAlg string
	Prot string
	Mode string
}

type IMSRegisterPolicy struct {
	ID                               string
	TemporaryStatusCodes             []int
	ForbiddenStatusCodes             []int
	InitialRejectFallbackStatusCodes []int
	TemporaryRetrySeconds            int
}

type IMSRegisterTemplate struct {
	ID                          string
	SupportedHeader             string
	AllowHeader                 string
	ICSIRef                     string
	SecAgreeMode                string
	SecurityClientMechanisms    []IPSec3GPPSecurityMechanism
	ContactParamOrder           []string
	IncludePANIAuthenticated    bool
	StrictSecurityServerOffer   bool
	EnableInitialRejectFallback bool
	UsePlainDigestPlaceholder   bool
	RegisterPolicy              IMSRegisterPolicy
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
	IMSRealm              string
	DeviceModel           string
	DPDIntervalSeconds    int
	NATKeepaliveSeconds   int
	ReauthIntervalSeconds int
	IKEProposals          []string
	ESPProposals          []string
	IMSRegisterTemplate   IMSRegisterTemplate
}

type LoadResult struct {
	Path    string
	Missing bool
	Count   int
}

var (
	overridesMu    sync.RWMutex
	overrideLoaded int
)

func ResolveEffectiveCarrierConfig(in EffectiveCarrierConfigInput) EffectiveCarrierConfig {
	mcc := normalizeMCC(in.MCC)
	mnc := normalizeMNC(in.MNC)
	if cfg, ok := builtinPresets[mcc+"/"+mnc]; ok {
		cfg.MCC = mcc
		cfg.MNC = mnc
		return cfg
	}
	return EffectiveCarrierConfig{
		MCC:      mcc,
		MNC:      mnc,
		PresetID: "",
	}
}

func LoadCarrierOverrides(path string) (LoadResult, error) {
	if strings.TrimSpace(path) == "" {
		path = filepath.Join("config", "carrier_overrides.yaml")
	}
	result := LoadResult{Path: path}
	body, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			result.Missing = true
			return result, nil
		}
		return result, err
	}
	count := strings.Count(string(body), "\n  - mcc:")
	if count == 0 {
		count = strings.Count(string(body), "\n- mcc:")
	}
	overridesMu.Lock()
	overrideLoaded = count
	overridesMu.Unlock()
	result.Count = count
	return result, nil
}

func ClearCarrierOverrides() {
	overridesMu.Lock()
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

func normalizeMCC(s string) string {
	s = onlyDigits(s)
	if len(s) > 3 {
		return s[:3]
	}
	return s
}

func normalizeMNC(s string) string {
	s = onlyDigits(s)
	for len(s) > 1 && strings.HasPrefix(s, "0") {
		if _, ok := builtinPresets["000/"+s]; ok {
			break
		}
		trimmed := strings.TrimPrefix(s, "0")
		if trimmed == "" {
			break
		}
		s = trimmed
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

var builtinPresets = map[string]EffectiveCarrierConfig{
	"310/280": {
		PresetID:           "att_310280",
		CustomEPDG:         "epdg.epc.att.net",
		APN:                "ims",
		DPDIntervalSeconds: 600,
		IMSIdentitySource:  "isim",
		E911: E911Policy{
			Enabled:            true,
			Provider:           "att_entitlement",
			EntitlementURL:     "https://sentitlement2.mobile.att.net/",
			WebsheetHostPolicy: "public_https",
		},
		IKEProposals: []string{"aes128-sha256-modp2048"},
		ESPProposals: []string{"aes128-sha256"},
	},
	"310/410": {
		PresetID:           "LycaMobile_310410",
		CustomEPDG:         "epdg.epc.att.net",
		APN:                "ims",
		DPDIntervalSeconds: 600,
		IMSIdentitySource:  "isim",
		E911: E911Policy{
			Enabled:            true,
			Provider:           "att_entitlement",
			EntitlementURL:     "https://sentitlement2.mobile.att.net/",
			WebsheetHostPolicy: "public_https",
		},
		IKEProposals: []string{"aes128-sha256-modp2048"},
		ESPProposals: []string{"aes128-sha256"},
	},
	"310/240": {
		PresetID:     "T-Mobile_240",
		ESPProposals: []string{"aes128-sha256", "aes128-sha1"},
		E911: E911Policy{
			Enabled:            true,
			Provider:           "T-Mobile_entitlement",
			EntitlementURL:     "https://eas3.msg.t-mobile.com/",
			WebsheetHostPolicy: "public_https",
		},
	},
	"310/260": {
		PresetID:     "T-Mobile_260",
		ESPProposals: []string{"aes128-sha256", "aes128-sha1"},
		E911: E911Policy{
			Enabled:            true,
			Provider:           "T-Mobile_entitlement",
			EntitlementURL:     "https://eas3.msg.t-mobile.com/",
			WebsheetHostPolicy: "public_https",
		},
	},
	"234/020": {PresetID: "three_uk_234020", DeviceModel: "rmx3366", DPDIntervalSeconds: 600, IKEProposals: []string{"aes256-sha256-modp2048"}, ESPProposals: []string{"aes128-sha256"}},
	"234/20":  {PresetID: "three_uk_234020", DeviceModel: "rmx3366", DPDIntervalSeconds: 600, IKEProposals: []string{"aes256-sha256-modp2048"}, ESPProposals: []string{"aes128-sha256"}},
	"454/003": {PresetID: "three_hk_454003", CustomEPDG: "wlan.three.com.hk", IPStack: "ipv4", AKAChallengeMode: "checkcode", IKEProposals: []string{"aes256-sha256-modp2048"}, ESPProposals: []string{"aes256-sha256", "aes128-sha256"}},
	"454/3":   {PresetID: "three_hk_454003", CustomEPDG: "wlan.three.com.hk", IPStack: "ipv4", AKAChallengeMode: "checkcode", IKEProposals: []string{"aes256-sha256-modp2048"}, ESPProposals: []string{"aes256-sha256", "aes128-sha256"}},
	"454/000": {PresetID: "csl_454000", IPStack: "ipv4", AKAChallengeMode: "omit", IKEProposals: []string{"aes256-sha256-modp2048"}, ESPProposals: []string{"aes256-sha256", "aes128-sha256"}},
	"454/0":   {PresetID: "csl_454000", IPStack: "ipv4", AKAChallengeMode: "omit", IKEProposals: []string{"aes256-sha256-modp2048"}, ESPProposals: []string{"aes256-sha256", "aes128-sha256"}},
	"234/10":  {PresetID: "giffgaff_23410", DeviceModel: "rmx3366", ReauthIntervalSeconds: 180, IKEProposals: []string{"aes256-sha512-prfsha512-modp2048"}, ESPProposals: []string{"aes256-sha512"}},
	"234/33":  {PresetID: "CTEUK_23433", DeviceModel: "rmx3366"},
	"262/03":  {PresetID: "O2_de_26203", CustomEPDG: "epdg.epc.mnc003.mcc262.pub.3gppnetwork.org", NATKeepaliveSeconds: 20, DPDIntervalSeconds: 600, DeviceModel: "iphone15,4", IKEProposals: []string{"aes256-sha256-prfsha1-modp2048"}, ESPProposals: []string{"aes256-sha256"}},
	"262/3":   {PresetID: "O2_de_26203", CustomEPDG: "epdg.epc.mnc003.mcc262.pub.3gppnetwork.org", NATKeepaliveSeconds: 20, DPDIntervalSeconds: 600, DeviceModel: "iphone15,4", IKEProposals: []string{"aes256-sha256-prfsha1-modp2048"}, ESPProposals: []string{"aes256-sha256"}},
	"262/07":  {PresetID: "O2_de_26207_alias", CustomEPDG: "epdg.epc.mnc007.mcc262.pub.3gppnetwork.org", NATKeepaliveSeconds: 20, DPDIntervalSeconds: 600, DeviceModel: "iphone15,4", IKEProposals: []string{"aes256-sha256-prfsha1-modp2048"}, ESPProposals: []string{"aes256-sha256"}},
	"262/7":   {PresetID: "O2_de_26207_alias", CustomEPDG: "epdg.epc.mnc007.mcc262.pub.3gppnetwork.org", NATKeepaliveSeconds: 20, DPDIntervalSeconds: 600, DeviceModel: "iphone15,4", IKEProposals: []string{"aes256-sha256-prfsha1-modp2048"}, ESPProposals: []string{"aes256-sha256"}},
	"204/04":  {PresetID: "vodafone_nl_20404", CustomEPDG: "epdg.epc.mnc004.mcc204.pub.3gppnetwork.org", APN: "ims", DPDIntervalSeconds: 600, IKEProposals: []string{"aes256-sha256-prfsha512-modp2048"}, ESPProposals: []string{"aes256-sha256"}},
	"204/4":   {PresetID: "vodafone_nl_20404", CustomEPDG: "epdg.epc.mnc004.mcc204.pub.3gppnetwork.org", APN: "ims", DPDIntervalSeconds: 600, IKEProposals: []string{"aes256-sha256-prfsha512-modp2048"}, ESPProposals: []string{"aes256-sha256"}},
	"530/05":  {PresetID: "spark_nz_53005", CustomEPDG: "epdg.epc.mnc005.mcc530.pub.3gppnetwork.spark.co.nz", DeviceModel: "iphone15,4", DPDIntervalSeconds: 600, IKEProposals: []string{"aes256-sha256-prfsha256-modp2048"}, ESPProposals: []string{"aes256-sha256"}, IMSDomain: "ims.mnc005.mcc530.3gppnetwork.org", IMSRealm: "ims.mnc005.mcc530.3gppnetwork.org"},
	"530/5":   {PresetID: "spark_nz_53005", CustomEPDG: "epdg.epc.mnc005.mcc530.pub.3gppnetwork.spark.co.nz", DeviceModel: "iphone15,4", DPDIntervalSeconds: 600, IKEProposals: []string{"aes256-sha256-prfsha256-modp2048"}, ESPProposals: []string{"aes256-sha256"}, IMSDomain: "ims.mnc005.mcc530.3gppnetwork.org", IMSRealm: "ims.mnc005.mcc530.3gppnetwork.org"},
	"530/24":  {PresetID: "2degrees_nz_53024", CustomEPDG: "epdg.ims.2degrees.net.nz", IPStack: "ipv4", DPDIntervalSeconds: 300, IKEProposals: []string{"aes256-sha512-prfsha512-modp1024"}, ESPProposals: []string{"aes256-sha512"}},
}
