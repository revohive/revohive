package identity

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iniwex5/vowifi-go/runtimehost/carrier"
)

type IMSIdentitySource string

const (
	IMSIdentitySourceUSIM IMSIdentitySource = "usim"
	IMSIdentitySourceISIM IMSIdentitySource = "isim"
)

type AKAAppPreference string

const (
	AKAAppPreferenceUSIM       AKAAppPreference = "usim"
	AKAAppPreferenceAuto       AKAAppPreference = "auto"
	AKAAppPreferenceISIM       AKAAppPreference = "isim"
	AKAAppPreferenceISIMStrict AKAAppPreference = "isim_strict"
)

type Profile struct {
	IMSI string
	MCC  string
	MNC  string
	IMEI string
	SMSC string
}

type Identity struct {
	IMPI   string
	IMPU   []string
	Domain string
}

type IMSIdentity struct {
	IMPI             string
	IMPU             string
	Domain           string
	RequestedSource  string
	ActualSource     IMSIdentitySource
	AKAAppPreference AKAAppPreference
	Applied          bool
}

type IMSIdentityResult = IMSIdentity

type AuthPlan struct {
	AKAAppPreference AKAAppPreference
}

type PreparedSession struct {
	Profile            Profile
	EffectiveCarrier   carrier.EffectiveCarrierConfig
	EPDGSource         string
	EPDGAddr           string
	IdentityIMEISource string
	IMSIdentity        IMSIdentity
	AuthPlan           AuthPlan
	PreparedAt         time.Time
}

type PrepareStartInput struct {
	DeviceID            string
	Profile             Profile
	RuntimeEPDGOverride string
	Access              ModemAccess
}

type IdentityProvider interface {
	GetISIMIdentity() (Identity, error)
}

type AccessCapabilities struct {
	IMSIdentityProvider bool
	LogicalChannel      bool
	APDU                bool
}

type ModemAccess interface {
	IMSIdentityProvider() IdentityProvider
	Capabilities() AccessCapabilities
}

type Modem interface {
	DeviceID() string
	OpenLogicalChannel(aid string) (int, error)
	CloseLogicalChannel(channel int) error
	TransmitAPDU(channel int, hexAPDU string) (string, error)
}

func PrepareStart(in PrepareStartInput) (PreparedSession, error) {
	profile := normalizeProfile(in.Profile)
	cfg := carrier.ResolveEffectiveCarrierConfig(carrier.EffectiveCarrierConfigInput{MCC: profile.MCC, MNC: profile.MNC})
	prepared := PreparedSession{
		Profile:            profile,
		EffectiveCarrier:   cfg,
		IdentityIMEISource: "profile",
		PreparedAt:         time.Now(),
	}

	if override := strings.TrimSpace(in.RuntimeEPDGOverride); override != "" {
		prepared.EPDGAddr = override
		prepared.EPDGSource = "redirect"
	} else if cfg.CustomEPDG != "" {
		prepared.EPDGAddr = cfg.CustomEPDG
		prepared.EPDGSource = "preset"
	} else if profile.MCC != "" && profile.MNC != "" {
		prepared.EPDGAddr = fmt.Sprintf("epdg.epc.mnc%03s.mcc%03s.pub.3gppnetwork.org", numericWidth(profile.MNC, 3), numericWidth(profile.MCC, 3))
		prepared.EPDGSource = "standard"
	}

	domain := cfg.IMSDomain
	if domain == "" && profile.MCC != "" && profile.MNC != "" {
		domain = fmt.Sprintf("ims.mnc%03s.mcc%03s.3gppnetwork.org", numericWidth(profile.MNC, 3), numericWidth(profile.MCC, 3))
	}

	requested := strings.TrimSpace(cfg.IMSIdentitySource)
	if requested == "" {
		requested = string(IMSIdentitySourceUSIM)
	}

	if requested == string(IMSIdentitySourceISIM) {
		id, err := readISIMFromAccess(in.Access)
		if err != nil {
			return PreparedSession{}, err
		}
		if err := validateISIMIdentity(id); err != nil {
			return PreparedSession{}, err
		}
		prepared.IMSIdentity = IMSIdentity{
			IMPI:             strings.TrimSpace(id.IMPI),
			IMPU:             strings.TrimSpace(id.IMPU[0]),
			Domain:           strings.TrimSpace(id.Domain),
			RequestedSource:  requested,
			ActualSource:     IMSIdentitySourceISIM,
			AKAAppPreference: AKAAppPreferenceISIMStrict,
			Applied:          true,
		}
		prepared.AuthPlan.AKAAppPreference = AKAAppPreferenceISIMStrict
		return prepared, nil
	}

	prepared.IMSIdentity = IMSIdentity{
		IMPI:             defaultIMPI(profile, domain),
		IMPU:             defaultIMPU(profile, domain),
		Domain:           domain,
		RequestedSource:  requested,
		ActualSource:     IMSIdentitySourceUSIM,
		AKAAppPreference: AKAAppPreferenceUSIM,
		Applied:          true,
	}
	prepared.AuthPlan.AKAAppPreference = AKAAppPreferenceUSIM
	return prepared, nil
}

func ReadISIMIdentity(Modem) (Identity, error) {
	return Identity{}, errors.New("ISIM identity APDU reader not implemented")
}

func readISIMFromAccess(access ModemAccess) (Identity, error) {
	if access == nil {
		return Identity{}, errors.New("ISIM 身份不完整: access unavailable")
	}
	provider := access.IMSIdentityProvider()
	if provider == nil {
		return Identity{}, errors.New("ISIM 身份不完整: provider unavailable")
	}
	return provider.GetISIMIdentity()
}

func validateISIMIdentity(id Identity) error {
	if strings.TrimSpace(id.IMPI) == "" || len(id.IMPU) == 0 || strings.TrimSpace(id.IMPU[0]) == "" || strings.TrimSpace(id.Domain) == "" {
		return errors.New("ISIM 身份不完整")
	}
	return nil
}

func normalizeProfile(p Profile) Profile {
	p.IMSI = strings.TrimSpace(p.IMSI)
	p.MCC = onlyDigits(p.MCC)
	p.MNC = onlyDigits(p.MNC)
	p.IMEI = strings.TrimSpace(p.IMEI)
	p.SMSC = strings.TrimSpace(p.SMSC)
	if p.MCC == "" && len(p.IMSI) >= 3 {
		p.MCC = p.IMSI[:3]
	}
	if p.MNC == "" && len(p.IMSI) >= 6 {
		p.MNC = p.IMSI[3:6]
	}
	return p
}

func NormalizeProfile(p Profile) Profile {
	return normalizeProfile(p)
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

func numericWidth(s string, width int) string {
	s = onlyDigits(s)
	if len(s) >= width {
		return s
	}
	return strings.Repeat("0", width-len(s)) + s
}

func defaultIMPI(profile Profile, domain string) string {
	if profile.IMSI == "" || domain == "" {
		return ""
	}
	return profile.IMSI + "@" + domain
}

func defaultIMPU(profile Profile, domain string) string {
	if profile.IMSI == "" || domain == "" {
		return ""
	}
	return "sip:" + profile.IMSI + "@" + domain
}
