package imscore

import (
	"fmt"
	"strings"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/vowifi/imsheaders"
	"github.com/iniwex5/vowifi-go/internal/vowifi/sipkit"
)

const smsContentType = "application/vnd.3gpp.sms"

const (
	defaultSMSMESSAGESupportedHeader = "path, 100rel, replaces, gruu"
	defaultSMSMESSAGEAllowHeader     = "ACK, BYE, CANCEL, INFO, INVITE, MESSAGE, NOTIFY, OPTIONS, PRACK, REFER, UPDATE"
	defaultSMSPPreferredService      = "urn:urn-7:3gpp-service.ims.icsi.mmtel"
)

type RegisterPolicy struct {
	ID                               string
	TemporaryStatusCodes             []int
	ForbiddenStatusCodes             []int
	InitialRejectFallbackStatusCodes []int
	TemporaryRetrySeconds            int
}

type SIPMessageConfig struct {
	Domain                      string
	PrivateIdentity             string
	PublicIdentity              string
	MCC                         string
	MNC                         string
	IMEI                        string
	DeviceModel                 string
	LocalHost                   string
	LocalPort                   int
	RemoteAddr                  string
	RegistrarCandidates         []string
	Transport                   string
	UserAgent                   string
	RouteSet                    []string
	PAccessNetworkInfo          string
	ICSIRef                     string
	SMSRoutingMethod            string
	SMSRoutingGW                string
	SupportedHeader             string
	AllowHeader                 string
	ContactAccessType           string
	ContactUserMode             string
	ContactParamOrder           []string
	ExpiresSeconds              int
	RegisterRouteMode           string
	IncludePANIAuthenticated    bool
	SecAgreeMode                string
	UsePlainDigestPlaceholder   bool
	StrictSecurityServerOffer   *bool
	EnableInitialRejectFallback bool
	RegisterPolicy              RegisterPolicy
	SecurityClientMechanisms    []SecurityMechanism
	SecurityClientSPI           uint32
	SecurityClientSPIs          uint32
	SecurityClientPort          int
	SecurityClientPortS         int
}

func (s *Service) buildOutboundMESSAGE(msg OutboundSMSMessage) (*sip.Request, error) {
	if s == nil {
		return nil, ErrNotRegistered
	}
	to := strings.TrimSpace(msg.To)
	if to == "" {
		return nil, fmt.Errorf("SMS target is empty")
	}
	body := msg.RPDU
	if len(body) == 0 {
		return nil, fmt.Errorf("SMS RPDU is empty")
	}
	target, err := s.outboundSMSRequestURI()
	if err != nil {
		return nil, err
	}
	return s.buildSMSMESSAGE(target, body, msg.CallID, msg.CSeq, "")
}

func (s *Service) buildSMSMESSAGE(target sip.Uri, body []byte, callID string, cseq uint32, inReplyTo string) (*sip.Request, error) {
	if s == nil {
		return nil, ErrNotRegistered
	}
	if strings.TrimSpace(target.Host) == "" {
		return nil, fmt.Errorf("IMS SMS request URI host is empty")
	}
	if len(body) == 0 {
		return nil, fmt.Errorf("SMS RPDU is empty")
	}

	from, err := s.registrationPublicAOR()
	if err != nil {
		return nil, err
	}
	localHost := strings.Trim(strings.TrimSpace(s.localHost), "[]")
	if localHost == "" {
		localHost = "0.0.0.0"
	}
	localPort := s.localPort
	contactPort := registerContactPort(s.localPort)
	transport := strings.TrimSpace(s.transport)
	protectedMode := false
	if protected, ok := s.protectedSIPRoute(); ok {
		localPort = protected.LocalPortC
		contactPort = protected.LocalPortS
		transport = "tcp"
		protectedMode = true
	}
	if transport == "" {
		transport = "udp"
	}

	contact := sipkit.SIPURI(s.registerContactUser(), localHost)
	contact.Port = contactPort
	contactParams := sip.NewParams()
	if imei := s.imeiForSIPInstance(); imei != "" {
		contactParams.Add("+sip.instance", quoteContactParamValue(imsheaders.NormalizeSipInstance(imei)))
	}
	contactParams.Add("+g.3gpp.smsip", "")

	headers := make([]sipkit.Header, 0, 14)
	if route := s.subscriptionRouteHeaderValue(); route != "" {
		headers = append(headers, sipkit.Header{Name: "Route", Value: route})
	}
	if protectedMode {
		headers = append(headers,
			sipkit.Header{Name: "Require", Value: "sec-agree"},
			sipkit.Header{Name: "Proxy-Require", Value: "sec-agree"},
		)
	}
	headers = append(headers,
		sipkit.Header{Name: "Content-Type", Value: smsContentType},
		sipkit.Header{Name: "Accept-Contact", Value: "*;+g.3gpp.smsip;explicit;require"},
		sipkit.Header{Name: "Request-Disposition", Value: "no-fork"},
	)
	if inReplyTo = strings.TrimSpace(inReplyTo); inReplyTo != "" {
		headers = append(headers, sipkit.Header{Name: "In-Reply-To", Value: inReplyTo})
	}
	headers = append(headers, sipkit.Header{Name: "P-Preferred-Service", Value: defaultSMSPPreferredService})
	if pani := s.pAccessNetworkInfo(); pani != "" {
		headers = append(headers, sipkit.Header{Name: "P-Access-Network-Info", Value: pani})
	}
	headers = append(headers, sipkit.Header{Name: "P-Preferred-Identity", Value: "<" + from.String() + ">"})
	if verify := strings.TrimSpace(s.securityVerifyHeader); protectedMode && verify != "" {
		headers = append(headers, sipkit.Header{Name: "Security-Verify", Value: verify})
	}
	if userAgent := strings.TrimSpace(s.userAgent); userAgent != "" {
		headers = append(headers, sipkit.Header{Name: "User-Agent", Value: userAgent})
	}
	supported := defaultSMSMESSAGESupportedHeader
	if protectedMode {
		supported += ", sec-agree"
	}
	headers = append(headers,
		sipkit.Header{Name: "Supported", Value: supported},
		sipkit.Header{Name: "Allow", Value: defaultSMSMESSAGEAllowHeader},
	)

	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = newSMSCallID()
	}
	if cseq == 0 {
		cseq = s.nextSIPCSeq()
	}
	return sipkit.BuildIMSRequest(sipkit.IMSRequestConfig{
		Method:        sip.MESSAGE,
		RequestURI:    target,
		From:          from,
		To:            target,
		Contact:       contact,
		ContactParams: contactParams,
		CallID:        callID,
		CSeq:          cseq,
		LocalHost:     localHost,
		LocalPort:     localPort,
		Transport:     transport,
		Headers:       headers,
		Body:          body,
	})
}

func newSMSCallID() string {
	return newContactUUID()
}

func (s *Service) imeiForSIPInstance() string {
	if s == nil {
		return ""
	}
	if strings.TrimSpace(s.imei) != "" {
		return strings.TrimSpace(s.imei)
	}
	if s.deviceModel != "" {
		return GenerateRandomIMEIForModel(s.deviceModel)
	}
	return ""
}

func (s *Service) pAccessNetworkInfo() string {
	if s == nil {
		return ""
	}
	if strings.TrimSpace(s.pani) != "" {
		return strings.TrimSpace(s.pani)
	}
	country := CountryISO2FromMCC(s.mcc)
	if country == "" {
		return ""
	}
	return fmt.Sprintf(`IEEE-802.11;country=%s`, country)
}

func defaultIMSDomain(mcc, mnc string) string {
	mcc = onlyDigits(mcc)
	mnc = onlyDigits(mnc)
	if mcc == "" || mnc == "" {
		return ""
	}
	if len(mnc) < 3 {
		mnc = strings.Repeat("0", 3-len(mnc)) + mnc
	}
	if len(mcc) < 3 {
		mcc = strings.Repeat("0", 3-len(mcc)) + mcc
	}
	return fmt.Sprintf("ims.mnc%s.mcc%s.3gppnetwork.org", mnc, mcc)
}

func onlyDigits(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
