package ims

import "strings"

const (
	defaultRegisterSupportedHeader     = "protected,sec-agree"
	defaultRegisterSupportedHeaderNoSA = "path"
	defaultRegisterAllowHeader         = "OPTIONS, REGISTER, SUBSCRIBE, NOTIFY, PUBLISH, INVITE, ACK, BYE, CANCEL, UPDATE, PRACK, REFER, INFO, MESSAGE"
	defaultRegisterICSIRef             = "urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel,urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.msg,urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.sms"
	defaultRegisterContactAccessType   = "IEEE-802.11"
)

var defaultRegisterContactParamOrder = []string{
	"access_type",
	"sip_instance",
	"audio",
	"smsip",
	"icsi_ref",
}

var defaultRegisterSecurityMechanisms = []SecurityMechanism{
	{Alg: "hmac-md5-96", EAlg: "des-ede3-cbc", Prot: "esp", Mode: "trans"},
	{Alg: "hmac-md5-96", EAlg: "aes-cbc", Prot: "esp", Mode: "trans"},
	{Alg: "hmac-md5-96", EAlg: "null", Prot: "esp", Mode: "trans"},
	{Alg: "hmac-sha-1-96", EAlg: "des-ede3-cbc", Prot: "esp", Mode: "trans"},
	{Alg: "hmac-sha-1-96", EAlg: "aes-cbc", Prot: "esp", Mode: "trans"},
	{Alg: "hmac-sha-1-96", EAlg: "null", Prot: "esp", Mode: "trans"},
}

// DefaultSIPMessageConfig returns the single carrier-neutral IMS profile used
// before any evidence-backed carrier overrides are applied.
func DefaultSIPMessageConfig() SIPMessageConfig {
	return normalizeRegisterSIPConfig(SIPMessageConfig{})
}

func normalizeRegisterSIPConfig(cfg SIPMessageConfig) SIPMessageConfig {
	out := cfg
	if out.ExpiresSeconds <= 0 {
		out.ExpiresSeconds = 3600
	}
	out.ContactUserMode = strings.ToLower(strings.TrimSpace(out.ContactUserMode))
	out.RegisterRouteMode = strings.ToLower(strings.TrimSpace(out.RegisterRouteMode))
	out.SMSRoutingMethod = normalizeSMSRoutingMethod(out.SMSRoutingMethod)
	out.SMSRoutingGW = strings.TrimSpace(out.SMSRoutingGW)
	out.ICSIRef = registerICSIRefValue(out.ICSIRef)
	out.ContactAccessType = strings.TrimSpace(out.ContactAccessType)
	if out.ContactAccessType == "" {
		out.ContactAccessType = defaultRegisterContactAccessType
	}
	if len(out.ContactParamOrder) == 0 {
		out.ContactParamOrder = append([]string(nil), defaultRegisterContactParamOrder...)
	} else {
		out.ContactParamOrder = append([]string(nil), out.ContactParamOrder...)
	}

	secAgreeDisabled := registerSecAgreeExplicitlyDisabled(out.SecAgreeMode)
	if secAgreeDisabled {
		out.SecurityClientMechanisms = nil
		if strings.EqualFold(strings.TrimSpace(out.SupportedHeader), defaultRegisterSupportedHeader) {
			out.SupportedHeader = ""
		} else {
			out.SupportedHeader = removeCSVToken(out.SupportedHeader, "sec-agree")
		}
	} else if len(out.SecurityClientMechanisms) == 0 {
		out.SecurityClientMechanisms = append([]SecurityMechanism(nil), defaultRegisterSecurityMechanisms...)
	} else {
		out.SecurityClientMechanisms = append([]SecurityMechanism(nil), out.SecurityClientMechanisms...)
	}
	secAgreeEnabled := !secAgreeDisabled && (len(out.SecurityClientMechanisms) > 0 || registerSecAgreeExplicitlyEnabled(out.SecAgreeMode))

	out.SupportedHeader = strings.TrimSpace(out.SupportedHeader)
	switch {
	case out.SupportedHeader == "" && secAgreeEnabled:
		out.SupportedHeader = defaultRegisterSupportedHeader
	case out.SupportedHeader == "":
		out.SupportedHeader = defaultRegisterSupportedHeaderNoSA
	case secAgreeEnabled:
		out.SupportedHeader = ensureCSVToken(out.SupportedHeader, "sec-agree")
	}
	if strings.TrimSpace(out.AllowHeader) == "" {
		out.AllowHeader = defaultRegisterAllowHeader
	} else {
		out.AllowHeader = strings.TrimSpace(out.AllowHeader)
	}
	if out.StrictSecurityServerOffer == nil {
		strict := true
		out.StrictSecurityServerOffer = &strict
	}
	out.SecAgreeMode = strings.TrimSpace(out.SecAgreeMode)
	return out
}

func registerICSIRefValue(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		v = defaultRegisterICSIRef
	}
	v = strings.TrimSpace(strings.Trim(v, `"`))
	parts := strings.Split(v, ",")
	out := parts[:0]
	for _, part := range parts {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, ",")
}

func registerSecAgreeExplicitlyDisabled(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "off", "false", "disabled", "disable", "none", "no":
		return true
	default:
		return false
	}
}

func registerSecAgreeExplicitlyEnabled(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "on", "true", "enabled", "enable", "required", "force", "forced", "strict":
		return true
	default:
		return false
	}
}

func ensureCSVToken(raw, token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return strings.TrimSpace(raw)
	}
	parts := strings.Split(raw, ",")
	for _, part := range parts {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return strings.TrimSpace(raw)
		}
	}
	base := strings.TrimSpace(raw)
	if base == "" {
		return token
	}
	return base + "," + token
}

func removeCSVToken(raw, token string) string {
	token = strings.TrimSpace(token)
	parts := strings.Split(raw, ",")
	out := parts[:0]
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" && !strings.EqualFold(part, token) {
			out = append(out, part)
		}
	}
	return strings.Join(out, ",")
}

func normalizeContactParamOrderToken(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "access_type", "accesstype", "+g.3gpp.accesstype", "g.3gpp.accesstype":
		return "access_type"
	case "sip_instance", "sipinstance", "+sip.instance", "sip.instance":
		return "sip_instance"
	case "audio":
		return "audio"
	case "smsip", "+g.3gpp.smsip", "g.3gpp.smsip":
		return "smsip"
	case "icsi_ref", "icsiref", "+g.3gpp.icsi-ref", "g.3gpp.icsi-ref":
		return "icsi_ref"
	case "mid_call", "+g.3gpp.mid-call", "g.3gpp.mid-call":
		return "mid_call"
	case "srvcc_alerting", "+g.3gpp.srvcc-alerting", "g.3gpp.srvcc-alerting":
		return "srvcc_alerting"
	case "ps2cs_srvcc_orig_pre_alerting", "+g.3gpp.ps2cs-srvcc-orig-pre-alerting", "g.3gpp.ps2cs-srvcc-orig-pre-alerting":
		return "ps2cs_srvcc_orig_pre_alerting"
	default:
		return ""
	}
}

func quoteContactParamValue(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v
	}
	return `"` + v + `"`
}
