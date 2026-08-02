package imscore

import (
	"fmt"
	"strings"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/vowifi/imsheaders"
	"github.com/iniwex5/vowifi-go/internal/vowifi/sipkit"
)

const smsContentType = "application/vnd.3gpp.sms"

type SIPMessageConfig struct {
	Domain                    string
	PrivateIdentity           string
	PublicIdentity            string
	MCC                       string
	MNC                       string
	IMEI                      string
	DeviceModel               string
	LocalHost                 string
	LocalPort                 int
	RemoteAddr                string
	Transport                 string
	UserAgent                 string
	RouteSet                  []string
	PAccessNetworkInfo        string
	ICSIRef                   string
	SupportedHeader           string
	AllowHeader               string
	ContactAccessType         string
	ContactUserMode           string
	ContactParamOrder         []string
	ExpiresSeconds            int
	RegisterRouteMode         string
	IncludePANIAuthenticated  bool
	SecAgreeMode              string
	StrictSecurityServerOffer bool
	UsePlainDigestPlaceholder bool
	SecurityClientMechanisms  []SecurityMechanism
	SecurityClientFullParams  bool
	SecurityClientSPI         uint32
	SecurityClientSPIs        uint32
	SecurityClientPort        int
	SecurityClientPortS       int
}

func (s *Service) buildOutboundMESSAGE(msg OutboundSMSMessage) (*sip.Request, error) {
	if s == nil {
		return nil, ErrNotRegistered
	}
	domain := s.domain
	if domain == "" {
		domain = defaultIMSDomain(s.mcc, s.mnc)
	}
	if domain == "" {
		return nil, fmt.Errorf("IMS domain is empty")
	}
	to := strings.TrimSpace(msg.To)
	if to == "" {
		return nil, fmt.Errorf("SMS target is empty")
	}
	body := msg.RPDU
	if len(body) == 0 {
		return nil, fmt.Errorf("SMS RPDU is empty")
	}

	fromUser := s.imsi
	if fromUser == "" {
		fromUser = "anonymous"
	}
	localHost := s.localHost
	if localHost == "" {
		localHost = "0.0.0.0"
	}
	contact := sipkit.SIPURI(fromUser, localHost)
	contactParams := sip.NewParams()
	if imei := s.imeiForSIPInstance(); imei != "" {
		contactParams.Add("+sip.instance", imsheaders.NormalizeSipInstance(imei))
	}
	contactParams.Add("+g.3gpp.smsip", "")

	recipient := sipkit.SIPURI(to, domain)
	if strings.HasPrefix(to, "+") {
		params := sip.NewParams()
		params.Add("user", "phone")
		recipient.UriParams = params
	}
	headers := []sipkit.Header{
		{Name: "Content-Type", Value: smsContentType},
		{Name: "Accept-Contact", Value: "*;+g.3gpp.smsip;explicit;require"},
	}
	if s.icsiRef != "" {
		headers = append(headers, sipkit.Header{Name: "P-Preferred-Service", Value: s.icsiRef})
	}
	if pani := s.pAccessNetworkInfo(); pani != "" {
		headers = append(headers, sipkit.Header{Name: "P-Access-Network-Info", Value: pani})
	}

	callID := strings.TrimSpace(msg.CallID)
	if callID == "" {
		callID = fmt.Sprintf("%s-%d", msg.MessageID, msg.PartNo)
	}
	return sipkit.BuildIMSRequest(sipkit.IMSRequestConfig{
		Method:        sip.MESSAGE,
		RequestURI:    recipient,
		From:          sipkit.SIPURI(fromUser, domain),
		To:            recipient,
		Contact:       contact,
		ContactParams: contactParams,
		CallID:        callID,
		CSeq:          uint32(msg.PartNo),
		LocalHost:     localHost,
		LocalPort:     s.localPort,
		Transport:     s.transport,
		Headers:       headers,
		Body:          body,
	})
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
