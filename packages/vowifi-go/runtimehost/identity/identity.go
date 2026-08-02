package identity

import (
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

type logicalChannelAIDResolver interface {
	ResolveLogicalChannelAID(app string, fallbackAID string) (aid string, source string, err error)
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
