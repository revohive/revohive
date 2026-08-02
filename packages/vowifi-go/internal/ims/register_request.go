package ims

import (
	"errors"
	"strconv"
	"strings"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/imsheaders"
	"github.com/iniwex5/vowifi-go/internal/sipkit"
)

// buildREGISTER builds the initial-registration shape used by focused request
// construction tests. Runtime refresh and deregistration always go through
// exchangeREGISTER so their cached AKA credentials cannot be bypassed.
func (s *Service) buildREGISTER(authorization string, cseq uint32) (*sip.Request, error) {
	proposal, err := s.newRegisterSecurityProposal(registerInitial)
	if err != nil {
		return nil, err
	}
	return s.buildREGISTERForOperationWithProposal(registerInitial, authorization, cseq, proposal, "")
}

func (s *Service) buildREGISTERForOperationWithProposal(op registerOperation, authorization string, cseq uint32, proposal securityClientProposal, securityVerifyOverride string) (*sip.Request, error) {
	expires := op.expires(s)
	domain := s.registerRealm()
	if domain == "" {
		return nil, errors.New("IMS domain is empty")
	}
	requestURI := sipkit.SIPURI("", domain)
	user := s.publicIdentityUser()
	contactUser := s.registerContactUser()
	localHost := s.localHost
	if localHost == "" {
		localHost = "0.0.0.0"
	}
	contact := sipkit.SIPURI(contactUser, localHost)
	contact.Port = s.registerContactPortForProposal(proposal)
	contact.UriParams = registerContactURIParams(s.transport)
	contactParams := s.registerContactParams()
	if expires == 0 {
		contactParams.Add("expires", "0")
	}
	// IMS AKA requires even the initial (unauthenticated) REGISTER to carry an
	// Authorization header advertising the private identity (IMPI) with an empty
	// response and nonce, so the S-CSCF can locate the subscriber and issue the
	// 401 challenge. Without it the network rejects the request with 403 Forbidden.
	// After the challenge, buildREGISTER is called with the fully computed digest.
	bootstrap := op == registerInitial && strings.TrimSpace(authorization) == ""
	if bootstrap {
		authorization = buildBootstrapAuthorizationAKAv1MD5(
			requestURI.String(),
			s.privateIdentityUser(),
			domain,
			!s.usePlainDigestPlaceholder,
		)
	}
	pani := s.pAccessNetworkInfo()

	headers := make([]sipkit.Header, 0, 14)
	headers = append(headers, sipkit.Header{Name: "Expires", Value: strconv.Itoa(expires)})
	if s.secAgreeEnabled() {
		headers = append(headers,
			sipkit.Header{Name: "Require", Value: "sec-agree"},
			sipkit.Header{Name: "Proxy-Require", Value: "sec-agree"},
		)
	}
	if s.supportedHeader != "" {
		headers = append(headers, sipkit.Header{Name: "Supported", Value: s.supportedHeader})
	}
	if s.allowHeader != "" {
		headers = append(headers, sipkit.Header{Name: "Allow", Value: s.allowHeader})
	}
	includePANI := pani != "" && (!s.includePANIAuthenticated || !bootstrap)
	if includePANI && !s.usePlainDigestPlaceholder {
		headers = append(headers, sipkit.Header{Name: "P-Access-Network-Info", Value: pani})
	}
	if authorization != "" {
		headers = append(headers, sipkit.Header{Name: "Authorization", Value: authorization})
	}
	if includePANI && s.usePlainDigestPlaceholder {
		headers = append(headers, sipkit.Header{Name: "P-Access-Network-Info", Value: pani})
	}
	if userAgent := strings.TrimSpace(s.userAgent); userAgent != "" {
		headers = append(headers, sipkit.Header{Name: "User-Agent", Value: userAgent})
	}
	if route := s.registerRouteHeaderValue(); route != "" {
		headers = append(headers, sipkit.Header{Name: "Route", Value: route})
	}
	if securityClient := strings.TrimSpace(proposal.Header); securityClient != "" {
		headers = append(headers, sipkit.Header{Name: "Security-Client", Value: securityClient})
	}
	if s.secAgreeEnabled() {
		securityVerify := strings.TrimSpace(securityVerifyOverride)
		if securityVerify == "" {
			securityVerify = s.GetSecurityVerify()
		}
		if securityVerify != "" {
			headers = append(headers, sipkit.Header{Name: "Security-Verify", Value: securityVerify})
		}
	}
	req, err := sipkit.BuildIMSRequest(sipkit.IMSRequestConfig{
		Method:        sip.REGISTER,
		RequestURI:    requestURI,
		From:          sipkit.SIPURI(user, domain),
		To:            sipkit.SIPURI(user, domain),
		Contact:       contact,
		ContactParams: contactParams,
		CallID:        s.registerCallID,
		FromTag:       s.registerFromTag,
		CSeq:          cseq,
		LocalHost:     localHost,
		LocalPort:     s.localPort,
		Transport:     s.transport,
		Headers:       headers,
	})
	if err != nil {
		return nil, err
	}
	// The bootstrap REGISTER is sent over UDP, where RFC 5626 would require
	// STUN keep-alives. Only advertise the CRLF capability on the protected
	// TCP registration flow that this implementation can actually maintain.
	if expires > 0 && strings.EqualFold(req.Transport(), "tcp") {
		if via := req.Via(); via != nil {
			via.Params.Add("keep", "")
		}
	}
	return req, nil
}

func (s *Service) nextRegisterCSeq() uint32 {
	s.registerCSeq++
	if s.registerCSeq == 0 {
		s.registerCSeq = 1
	}
	return s.registerCSeq
}

func (s *Service) registerContactParams() sip.HeaderParams {
	params := sip.NewParams()
	if s == nil {
		return params
	}
	order := s.contactParamOrder
	if len(order) == 0 {
		order = defaultRegisterContactParamOrder
	}
	for _, raw := range order {
		switch normalizeContactParamOrderToken(raw) {
		case "access_type":
			if accessType := s.registerContactAccessType(); accessType != "" {
				params.Add("+g.3gpp.accesstype", quoteContactParamValue(accessType))
			}
		case "sip_instance":
			if imei := s.imeiForSIPInstance(); imei != "" {
				params.Add("+sip.instance", quoteContactParamValue(imsheaders.NormalizeSipInstance(imei)))
			}
		case "audio":
			params.Add("audio", "")
		case "smsip":
			params.Add("+g.3gpp.smsip", "")
		case "icsi_ref":
			if icsi := registerICSIRefValue(s.icsiRef); icsi != "" {
				params.Add("+g.3gpp.icsi-ref", quoteContactParamValue(icsi))
			}
		case "mid_call":
			params.Add("+g.3gpp.mid-call", "")
		case "srvcc_alerting":
			params.Add("+g.3gpp.srvcc-alerting", "")
		case "ps2cs_srvcc_orig_pre_alerting":
			params.Add("+g.3gpp.ps2cs-srvcc-orig-pre-alerting", "")
		}
	}
	return params
}

func registerContactPort(port int) int {
	if port > 0 {
		return port
	}
	return 5060
}

func (s *Service) registerContactPort() int {
	if s != nil && s.secAgreeEnabled() {
		s.ensureSecurityClientParameters()
		if s.securityClientPortS > 0 {
			return s.securityClientPortS
		}
	}
	if s == nil {
		return 5060
	}
	return registerContactPort(s.localPort)
}

func (s *Service) registerContactPortForProposal(proposal securityClientProposal) int {
	if proposal.PortS > 0 {
		return proposal.PortS
	}
	return s.registerContactPort()
}

func (s *Service) registerContactUser() string {
	if s == nil {
		return "anonymous"
	}
	if strings.EqualFold(strings.TrimSpace(s.contactUserMode), "uuid") && strings.TrimSpace(s.contactUser) != "" {
		return strings.TrimSpace(s.contactUser)
	}
	return s.publicIdentityUser()
}

func registerContactURIParams(transport string) sip.HeaderParams {
	params := sip.NewParams()
	tp := strings.ToLower(strings.TrimSpace(transport))
	if tp == "" {
		tp = "udp"
	}
	params.Add("transport", tp)
	return params
}

func (s *Service) registerContactAccessType() string {
	if s == nil {
		return ""
	}
	if accessType := strings.TrimSpace(s.contactAccessType); accessType != "" {
		return accessType
	}
	return defaultRegisterContactAccessType
}

func (s *Service) registerRouteHeaderValue() string {
	if s == nil {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(s.registerRouteMode), "omit") {
		return ""
	}
	for _, route := range s.registerRouteSetSnapshot() {
		if route = strings.TrimSpace(route); route != "" {
			return route
		}
	}
	return ""
}
