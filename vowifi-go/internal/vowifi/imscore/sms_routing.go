package imscore

import (
	"fmt"
	"strings"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/vowifi/sipkit"
)

const (
	smsRoutingSIPURI         = "sip_uri_smsc"
	smsRoutingTelURI         = "tel_uri_smsc"
	smsRoutingIPSMGW         = "ip_sm_gw"
	smsRoutingSIPNoUserPhone = "sip_uri_no_user_phone"
)

func normalizeSMSRoutingMethod(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "sip_uri_smsc":
		return smsRoutingSIPURI
	case "tel", "tel_uri", "tel_uri_smsc":
		return smsRoutingTelURI
	case "sm_gw", "ipsmgw", "ip_sm_gw":
		return smsRoutingIPSMGW
	case "no_user_phone", "sip_no_user_phone", "sip_uri_no_user_phone":
		return smsRoutingSIPNoUserPhone
	default:
		return smsRoutingSIPURI
	}
}

// normalizeE164 mirrors the reference implementation: long numeric national
// values gain a leading '+', while short codes and already-qualified values are
// preserved.
func normalizeE164(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || strings.HasPrefix(v, "+") || len(v) <= 6 {
		return v
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return v
		}
	}
	return "+" + v
}

func normalizeSMSRecipient(raw, mcc string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", fmt.Errorf("SMS target is empty")
	}

	hasPlus := strings.HasPrefix(v, "+")
	if hasPlus {
		v = v[1:]
	}
	var digits strings.Builder
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
			digits.WriteRune(r)
		case r == ' ' || r == '-' || r == '(' || r == ')' || r == '.':
			continue
		default:
			return "", fmt.Errorf("SMS target contains invalid character %q", r)
		}
	}
	v = digits.String()
	if v == "" {
		return "", fmt.Errorf("SMS target contains no digits")
	}
	if strings.HasPrefix(v, "00") {
		hasPlus = true
		v = strings.TrimPrefix(v, "00")
	}
	if v == "" {
		return "", fmt.Errorf("SMS target contains no subscriber digits")
	}
	if !hasPlus && len(v) <= 6 {
		return v, nil
	}

	callingCode := smsCallingCodeForMCC(mcc)
	if strings.HasPrefix(v, "0") {
		if callingCode == "" {
			return "", fmt.Errorf("SMS target %q uses national format but MCC %q has no calling-code mapping", raw, strings.TrimSpace(mcc))
		}
		v = strings.TrimPrefix(v, "0")
		if v == "" {
			return "", fmt.Errorf("SMS target contains no subscriber digits")
		}
		v = callingCode + v
	} else if !hasPlus && callingCode != "" && !strings.HasPrefix(v, callingCode) {
		v = callingCode + v
	}

	if v[0] == '0' {
		return "", fmt.Errorf("SMS target has invalid E.164 country code: %q", raw)
	}
	if len(v) > 15 {
		return "", fmt.Errorf("SMS target exceeds E.164 maximum length: %q", raw)
	}
	return "+" + v, nil
}

func smsCallingCodeForMCC(mcc string) string {
	switch CountryISO2FromMCC(mcc) {
	case "DE":
		return "49"
	case "GB":
		return "44"
	case "HK":
		return "852"
	case "NL":
		return "31"
	case "NZ":
		return "64"
	case "US":
		return "1"
	default:
		return ""
	}
}

func (s *Service) outboundSMSRequestURI() (sip.Uri, error) {
	if s == nil {
		return sip.Uri{}, ErrNotRegistered
	}
	smsc := normalizeE164(s.smsc)
	if smsc == "" {
		return sip.Uri{}, ErrSMSCUnavailable
	}

	switch normalizeSMSRoutingMethod(s.smsRoutingMethod) {
	case smsRoutingIPSMGW:
		raw := strings.TrimSpace(s.smsRoutingGW)
		if raw == "" {
			return sip.Uri{}, fmt.Errorf("IMS SMS route unavailable: sms_routing_method=ip_sm_gw requires sms_routing_gw")
		}
		return parseSMSRequestURI(raw)
	case smsRoutingTelURI:
		// sipgo renders non-SIP URI schemes from Host when there is no userinfo.
		return sip.Uri{Scheme: "tel", Host: smsc}, nil
	}

	domain := strings.TrimSpace(s.registerRealm())
	if domain == "" {
		domain = defaultIMSDomain(s.mcc, s.mnc)
	}
	if domain == "" {
		return sip.Uri{}, fmt.Errorf("IMS domain is empty")
	}
	target := sipkit.SIPURI(smsc, domain)
	if normalizeSMSRoutingMethod(s.smsRoutingMethod) != smsRoutingSIPNoUserPhone {
		params := sip.NewParams()
		params.Add("user", "phone")
		target.UriParams = params
	}
	return target, nil
}

func parseSMSRequestURI(raw string) (sip.Uri, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return sip.Uri{}, fmt.Errorf("IMS SMS route unavailable: SMS routing gateway is empty")
	}
	if !strings.Contains(v, ":") {
		v = "sip:" + v
	}
	var uri sip.Uri
	if err := sip.ParseUri(v, &uri); err != nil {
		return sip.Uri{}, fmt.Errorf("invalid SMS routing gateway %q: %w", raw, err)
	}
	if strings.TrimSpace(uri.Host) == "" {
		return sip.Uri{}, fmt.Errorf("invalid SMS routing gateway %q: host is empty", raw)
	}
	return uri, nil
}
