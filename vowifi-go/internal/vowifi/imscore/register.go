package imscore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	swusim "github.com/iniwex5/vowifi-go/engine/sim"
	"github.com/iniwex5/vowifi-go/internal/vowifi/imsheaders"
	"github.com/iniwex5/vowifi-go/internal/vowifi/sipkit"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"go.uber.org/zap"
)

type AKAChallengeInput struct {
	Username  string
	Realm     string
	Method    string
	URI       string
	SIM       swusim.AKAProvider
	NewCNonce func() (string, error)
}

type AKAChallengeResult struct {
	Authorization string
	Realm         string
	Nonce         string
	Algorithm     string
	QOP           string
	NC            string
	CNonce        string
	RAND          []byte
	AUTN          []byte
	RES           []byte
	CK            []byte
	IK            []byte
	AUTS          []byte
	SyncFailure   bool
}

type registerOperation uint8

var ErrRegisterAuthorizationUnavailable = errors.New("IMS REGISTER reusable AKA authorization unavailable")

const (
	registerInitial registerOperation = iota
	registerRefresh
	registerDeregister
	maxRegisterAuthRounds = 4
)

func (op registerOperation) String() string {
	switch op {
	case registerRefresh:
		return "refresh"
	case registerDeregister:
		return "deregister"
	default:
		return "initial"
	}
}

func (op registerOperation) expires(s *Service) int {
	if op == registerDeregister {
		return 0
	}
	return s.requestedRegisterExpires()
}

func (s *Service) requestedRegisterExpires() int {
	if s == nil {
		return 0
	}
	expires := s.expiresSeconds
	if minimum := int(s.registerMinExpires.Load()); minimum > expires {
		expires = minimum
	}
	return expires
}

// RegisterResponseError preserves the SIP failure metadata needed by the
// lifecycle scheduler. Callers can use errors.As without parsing log text.
type RegisterResponseError struct {
	Operation  string
	StatusCode int
	Reason     string
	RetryAfter time.Duration
	MinExpires int
	Response   *sip.Response
	Detail     string
	Cause      error
}

type RegisterTransportError struct {
	Operation string
	Err       error
}

func (e *RegisterTransportError) Error() string {
	if e == nil || e.Err == nil {
		return "IMS REGISTER transport failed"
	}
	return fmt.Sprintf("IMS REGISTER %s transport failed: %v", e.Operation, e.Err)
}

func (e *RegisterTransportError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func (e *RegisterResponseError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func (e *RegisterResponseError) Error() string {
	if e == nil {
		return "IMS REGISTER failed"
	}
	detail := strings.TrimSpace(e.Detail)
	if detail != "" {
		detail = ": " + detail
	}
	return fmt.Sprintf("IMS REGISTER %s failed: %d %s%s", e.Operation, e.StatusCode, strings.TrimSpace(e.Reason), detail)
}

func newRegisterResponseError(op registerOperation, res *sip.Response, detail string) *RegisterResponseError {
	err := &RegisterResponseError{Operation: op.String(), Response: res, Detail: strings.TrimSpace(detail)}
	if res == nil {
		return err
	}
	err.StatusCode = res.StatusCode
	err.Reason = strings.TrimSpace(res.Reason)
	err.RetryAfter, err.MinExpires = parseRegisterRetryHintsFromResponse(res)
	return err
}

func (s *Service) Register(ctx context.Context) error {
	if s == nil {
		return ErrNotRegistered
	}
	if s.closing.Load() || s.reconnectTriggering.Load() {
		return ErrNotRegistered
	}
	s.registerMu.Lock()
	defer s.registerMu.Unlock()
	op := registerInitial
	previousKeepalive := sipKeepalivePolicy{}
	if s.contactRegistered.Load() {
		op = registerRefresh
		previousKeepalive = s.currentSIPKeepalivePolicy()
		// RFC 6223 requires a registration keep-alive to be renegotiated by
		// every refresh. Stop the previous schedule as soon as refresh begins.
		s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
	}
	res, err := s.exchangeREGISTER(ctx, op)
	if err != nil {
		if previousKeepalive.enabled() && !s.closing.Load() && !s.reconnectTriggering.Load() {
			s.setSIPKeepalivePolicy(previousKeepalive)
		}
		return err
	}
	if s.closing.Load() || s.reconnectTriggering.Load() {
		return ErrNotRegistered
	}
	s.acceptREGISTER200(ctx, res)
	return nil
}

func (s *Service) deregister(ctx context.Context) error {
	if s == nil || !s.contactRegistered.Load() {
		return nil
	}
	s.registerMu.Lock()
	defer s.registerMu.Unlock()
	s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
	res, err := s.exchangeREGISTER(ctx, registerDeregister)
	if err != nil {
		return err
	}
	s.registered.Store(false)
	s.contactRegistered.Store(false)
	s.smsReady.Store(false)
	s.clearRegisterAuthorization()
	s.lifecycleMu.Lock()
	s.registerRefreshAt = time.Time{}
	s.registrationExpiresAt = time.Time{}
	s.nextRegisterAttemptAt = time.Time{}
	s.subscription = registrationEventSubscription{}
	s.lifecycleMu.Unlock()
	s.logger.Info("IMS 主动去注册成功",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.Int("code", res.StatusCode),
	)
	return nil
}

func (s *Service) exchangeREGISTER(ctx context.Context, op registerOperation) (*sip.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s.sipTx == nil {
		return nil, ErrNoSIPTransport
	}

	proposal, err := s.newRegisterSecurityProposal(op)
	if err != nil {
		return nil, err
	}
	authorization := ""
	proxyAuthorization := false
	authorizationReusable := false
	if op != registerInitial {
		authorization, proxyAuthorization = s.currentRegisterAuthorization()
		if strings.TrimSpace(authorization) == "" {
			return nil, ErrRegisterAuthorizationUnavailable
		}
		authorizationReusable = true
	}
	securityServerHeader := ""
	authRounds := 0
	var rekey *pendingIPSec3GPPRekey
	committed := false
	defer func() {
		if rekey != nil && !committed {
			_ = rekey.Abort()
		}
	}()
	for {
		cseq := s.nextRegisterCSeq()
		req, err := s.buildREGISTERForOperationWithProposal(op, authorization, cseq, proposal, securityServerHeader)
		if err != nil {
			return nil, err
		}
		if proxyAuthorization && authorization != "" {
			req.RemoveHeader("Authorization")
			req.AppendHeader(sip.NewHeader("Proxy-Authorization", authorization))
		}
		authenticated := authorization != ""
		s.logREGISTERRequest(op, cseq, authenticated, req)
		startedAt := time.Now()
		tx := s.sipTx
		if rekey != nil {
			tx = rekey
		}
		res, err := tx.Do(ctx, req)
		if err != nil {
			s.logREGISTERError(op, cseq, authenticated, err, time.Since(startedAt))
			return nil, &RegisterTransportError{Operation: op.String(), Err: err}
		}
		if res == nil {
			return nil, &RegisterTransportError{Operation: op.String(), Err: errors.New("empty SIP response")}
		}
		s.logREGISTERResponse(op, cseq, authenticated, res, time.Since(startedAt))
		if res.IsSuccess() {
			if rekey != nil {
				if err := s.commitIPSec3GPPRekey(rekey); err != nil {
					return res, err
				}
				committed = true
			}
			if authorizationReusable {
				s.storeRegisterAuthorization(authorization, proxyAuthorization)
			}
			s.logREGISTERSuccess(op, res)
			return res, nil
		}
		if res.StatusCode != sip.StatusUnauthorized && res.StatusCode != sip.StatusProxyAuthRequired {
			return res, newRegisterResponseError(op, res, "")
		}
		if authRounds >= maxRegisterAuthRounds {
			return res, newRegisterResponseError(op, res, "authentication challenge rounds exceeded")
		}

		authHeaderName, challenge := authenticationChallenge(res)
		if challenge == "" {
			return res, newRegisterResponseError(op, res, "missing auth header in 401/407")
		}
		if header := securityVerifyHeaderValue(res); header != "" {
			securityServerHeader = header
		}
		s.logREGISTERChallenge(op, cseq, authHeaderName, res)
		auth, err := ProcessAKAChallenge(challenge, AKAChallengeInput{
			Username: s.privateIdentityUser(),
			Realm:    s.registerRealm(),
			Method:   string(sip.REGISTER),
			URI:      req.Recipient.String(),
			SIM:      s.sim,
		})
		if err != nil {
			return res, err
		}
		// AUTS has no CK/IK. Discard any incomplete generation and send it on
		// the current old path, then create new SAs only after a normal AKA
		// result from the next challenge.
		if auth.SyncFailure {
			if rekey != nil {
				if err := rekey.Abort(); err != nil {
					return res, err
				}
				rekey = nil
			}
		} else {
			if op == registerInitial {
				if err := s.installIPSec3GPPForProposal(ctx, auth, securityServerHeader, proposal); err != nil {
					return res, err
				}
			} else if s.secAgreeEnabled() {
				if rekey != nil {
					if err := rekey.Abort(); err != nil {
						return res, err
					}
					rekey = nil
				}
				rekey, err = s.beginIPSec3GPPRekey(ctx, auth, securityServerHeader, proposal)
				if err != nil {
					return res, err
				}
			}
		}
		authorization = auth.Authorization
		proxyAuthorization = authHeaderName == "Proxy-Authenticate"
		authorizationReusable = !auth.SyncFailure
		authRounds++
	}
}

func (s *Service) currentRegisterAuthorization() (string, bool) {
	if s == nil {
		return "", false
	}
	s.registerAuthMu.RLock()
	defer s.registerAuthMu.RUnlock()
	return strings.TrimSpace(s.registerAuthorization), s.registerAuthorizationProxy
}

func (s *Service) storeRegisterAuthorization(value string, proxy bool) {
	if s == nil || strings.TrimSpace(value) == "" {
		return
	}
	s.registerAuthMu.Lock()
	s.registerAuthorization = strings.TrimSpace(value)
	s.registerAuthorizationProxy = proxy
	s.registerAuthMu.Unlock()
}

func (s *Service) clearRegisterAuthorization() {
	if s == nil {
		return
	}
	s.registerAuthMu.Lock()
	s.registerAuthorization = ""
	s.registerAuthorizationProxy = false
	s.registerAuthMu.Unlock()
}

func ProcessAKAChallenge(header string, in AKAChallengeInput) (AKAChallengeResult, error) {
	if strings.TrimSpace(header) == "" {
		return AKAChallengeResult{}, errors.New("missing auth header in 401")
	}
	if in.SIM == nil {
		return AKAChallengeResult{}, ErrNoAKAProvider
	}
	challenge := ParseDigestChallenge(header)
	nonce := strings.TrimSpace(challenge["nonce"])
	rand16, autn16, ok := ParseAKANonce(nonce)
	if !ok {
		return AKAChallengeResult{}, errors.New("nonce is not AKA")
	}
	realm := strings.TrimSpace(challenge["realm"])
	if realm == "" {
		realm = strings.TrimSpace(in.Realm)
	}
	uri := strings.TrimSpace(challenge["uri"])
	if uri == "" {
		uri = strings.TrimSpace(in.URI)
	}
	username := strings.TrimSpace(in.Username)
	method := strings.TrimSpace(in.Method)
	if method == "" {
		method = string(sip.REGISTER)
	}
	algorithm := strings.TrimSpace(challenge["algorithm"])
	if algorithm == "" {
		algorithm = defaultDigestAlgorithm
	}
	qop := normalizeDigestQOP(challenge["qop"])

	aka, err := in.SIM.CalculateAKA(rand16, autn16)
	if err != nil && (!errors.Is(err, swusim.ErrSyncFailure) || len(aka.AUTS) == 0) {
		return AKAChallengeResult{}, fmt.Errorf("CalculateAKA error: %w", err)
	}
	out := AKAChallengeResult{
		Realm:     realm,
		Nonce:     nonce,
		Algorithm: algorithm,
		QOP:       qop,
		RAND:      rand16,
		AUTN:      autn16,
		RES:       append([]byte(nil), aka.RES...),
		CK:        append([]byte(nil), aka.CK...),
		IK:        append([]byte(nil), aka.IK...),
		AUTS:      append([]byte(nil), aka.AUTS...),
	}
	if len(aka.AUTS) > 0 {
		out.SyncFailure = true
		out.Authorization = buildAUTSAuthorizationAKAv1MD5(username, realm, nonce, uri, aka.AUTS, algorithm)
		return out, nil
	}

	nc, cnonce := "", ""
	if qop != "" {
		nc = "00000001"
		newCNonce := in.NewCNonce
		if newCNonce == nil {
			newCNonce = randomDigestCNonce
		}
		c, err := newCNonce()
		if err != nil {
			return AKAChallengeResult{}, fmt.Errorf("generate cnonce error: %v", err)
		}
		cnonce = strings.TrimSpace(c)
	}
	response, err := ComputeAKAv1MD5DigestResponse(AKADigestResponseInput{
		Username: username,
		Realm:    realm,
		Method:   method,
		URI:      uri,
		Nonce:    nonce,
		QOP:      qop,
		NC:       nc,
		CNonce:   cnonce,
		RES:      aka.RES,
	})
	if err != nil {
		return AKAChallengeResult{}, fmt.Errorf("ComputeAKAv1MD5DigestResponse error: %v", err)
	}
	out.NC = nc
	out.CNonce = cnonce
	out.Authorization = buildAuthorizationAKAv1MD5(username, realm, nonce, uri, response, algorithm, qop, nc, cnonce)
	return out, nil
}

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

func (s *Service) acceptREGISTER200(ctx context.Context, res *sip.Response) {
	s.recordRegisterSuccess(res)
	s.contactRegistered.Store(true)
	s.configureRegistrationKeepalive(res)
	first := !s.registered.Swap(true)
	for _, h := range associatedNumberHeaders(res) {
		number := imsheaders.ExtractPhoneFromAssociatedMSISDN(h.Value())
		if number == "" || s.dispatch == nil {
			continue
		}
		s.dispatch.Dispatch(ctx, eventhost.LocalNumberLearned{
			DevID:  s.deviceID,
			IMSI:   s.imsi,
			Number: number,
			Source: h.Name(),
		})
	}
	if first && s.dispatch != nil {
		s.dispatch.Dispatch(ctx, eventhost.IMSRegistered{
			DevID: s.deviceID,
			IMSI:  s.imsi,
			Time:  s.now(),
		})
	}
	if strings.TrimSpace(s.smsc) == "" {
		s.logSMSCapabilityPending("smsc_unavailable")
	} else if s.smsReceiverReady() {
		s.notifySMSReady(ctx, "inbound_transport_ready")
	} else {
		s.logSMSCapabilityPending("inbound_transport_pending")
	}
}

func (s *Service) IsRegistered() bool {
	if s == nil || !s.registered.Load() {
		return false
	}
	return !s.expireRegistrationIfNeeded(s.now())
}

func authenticationChallenge(res *sip.Response) (string, string) {
	if res == nil {
		return "", ""
	}
	if res.StatusCode == sip.StatusProxyAuthRequired {
		if h := res.GetHeader("Proxy-Authenticate"); h != nil {
			return "Proxy-Authenticate", h.Value()
		}
	}
	if h := res.GetHeader("WWW-Authenticate"); h != nil {
		return "WWW-Authenticate", h.Value()
	}
	if h := res.GetHeader("Proxy-Authenticate"); h != nil {
		return "Proxy-Authenticate", h.Value()
	}
	return "", ""
}

func associatedNumberHeaders(res *sip.Response) []sip.Header {
	if res == nil {
		return nil
	}
	out := append([]sip.Header(nil), res.GetHeaders("P-Associated-URI")...)
	out = append(out, res.GetHeaders("P-Associated-MSISDN")...)
	return out
}

func (s *Service) privateIdentityUser() string {
	if s == nil {
		return ""
	}
	if strings.TrimSpace(s.privateID) != "" {
		return strings.TrimSpace(s.privateID)
	}
	if strings.TrimSpace(s.imsi) != "" {
		if domain := s.registerRealm(); domain != "" {
			return sipkit.IMSIPrivateIdentity(s.imsi, domain)
		}
		return strings.TrimSpace(s.imsi)
	}
	return "anonymous"
}

func (s *Service) publicIdentityUser() string {
	if s == nil {
		return ""
	}
	if strings.TrimSpace(s.publicID) != "" {
		return sipIdentityUser(s.publicID)
	}
	if strings.TrimSpace(s.imsi) != "" {
		return strings.TrimSpace(s.imsi)
	}
	return "anonymous"
}

func sipIdentityUser(raw string) string {
	v := strings.TrimSpace(raw)
	v = strings.Trim(v, "<>")
	v = strings.TrimSpace(v)
	lower := strings.ToLower(v)
	for _, prefix := range []string{"sips:", "sip:"} {
		if strings.HasPrefix(lower, prefix) {
			v = strings.TrimSpace(v[len(prefix):])
			break
		}
	}
	if strings.HasPrefix(strings.ToLower(v), "tel:") {
		v = strings.TrimSpace(v[4:])
	}
	if at := strings.IndexByte(v, '@'); at >= 0 {
		v = v[:at]
	}
	if end := strings.IndexAny(v, ";?"); end >= 0 {
		v = v[:end]
	}
	v = strings.Trim(v, "<>")
	v = strings.TrimSpace(v)
	if v == "" {
		return "anonymous"
	}
	return v
}

func (s *Service) registerRealm() string {
	if s == nil {
		return ""
	}
	if strings.TrimSpace(s.domain) != "" {
		return strings.TrimSpace(s.domain)
	}
	return defaultIMSDomain(s.mcc, s.mnc)
}

func (s *Service) logREGISTERRequest(op registerOperation, cseq uint32, auth bool, req *sip.Request) {
	if s == nil || s.logger == nil {
		return
	}
	fields := s.registerLogFields(op, cseq, auth,
		zap.String("local", sipAddrForLog(s.localHost, s.localPort)),
		zap.String("remote", s.currentRegistrar()),
		zap.String("transport", s.transport),
		zap.Bool("sec_agree", s.secAgreeEnabled()),
		zap.Bool("security_client_present", len(s.securityClient) > 0),
		zap.Bool("security_verify_present", s.GetSecurityVerify() != ""),
	)
	if req != nil {
		securityClient := registerHeaderValueForLog(req, "Security-Client")
		_, viaKeepRequested := requestViaParam(req, "keep")
		fields = append(fields,
			zap.String("request_uri", req.Recipient.String()),
			zap.Int("wire_len", len(req.String())),
			zap.Bool("authorization_present", req.GetHeader("Authorization") != nil || req.GetHeader("Proxy-Authorization") != nil),
			zap.String("contact", registerHeaderValueForLog(req, "Contact")),
			zap.String("supported", registerHeaderValueForLog(req, "Supported")),
			zap.String("allow", registerHeaderValueForLog(req, "Allow")),
			zap.String("p_access_network_info", registerHeaderValueForLog(req, "P-Access-Network-Info")),
			zap.Bool("user_agent_present", req.GetHeader("User-Agent") != nil),
			zap.Bool("route_present", req.GetHeader("Route") != nil),
			zap.String("route", registerHeaderValueForLog(req, "Route")),
			zap.Bool("via_keep_requested", viaKeepRequested),
			zap.String("security_client", securityClient),
			zap.Int("security_client_len", len(securityClient)),
			zap.Strings("header_order", registerHeaderOrder(req)),
		)
	}
	s.logger.Info("IMS REGISTER 发送", fields...)
}

func requestViaParam(req *sip.Request, name string) (string, bool) {
	if req == nil || req.Via() == nil {
		return "", false
	}
	return headerParamFold(req.Via().Params, name)
}

func responseViaParam(res *sip.Response, name string) (string, bool) {
	if res == nil || res.Via() == nil {
		return "", false
	}
	return headerParamFold(res.Via().Params, name)
}

func registerHeaderValueForLog(req *sip.Request, name string) string {
	if req == nil {
		return ""
	}
	header := req.GetHeader(name)
	if header == nil {
		return ""
	}
	return header.Value()
}

func registerHeaderOrder(req *sip.Request) []string {
	if req == nil {
		return nil
	}
	headers := req.Headers()
	out := make([]string, 0, len(headers))
	for _, h := range headers {
		if h == nil {
			continue
		}
		out = append(out, h.Name())
	}
	return out
}

func (s *Service) logREGISTERResponse(op registerOperation, cseq uint32, auth bool, res *sip.Response, elapsed time.Duration) {
	if s == nil || s.logger == nil {
		return
	}
	fields := s.registerLogFields(op, cseq, auth,
		zap.Duration("elapsed", elapsed),
		zap.Int64("elapsed_ms", elapsed.Milliseconds()),
	)
	if res != nil {
		viaKeep, viaKeepPresent := responseViaParam(res, "keep")
		fields = append(fields,
			zap.Int("code", res.StatusCode),
			zap.String("reason", strings.TrimSpace(res.Reason)),
			zap.Bool("www_authenticate_present", res.GetHeader("WWW-Authenticate") != nil),
			zap.Bool("proxy_authenticate_present", res.GetHeader("Proxy-Authenticate") != nil),
			zap.Bool("security_server_present", len(res.GetHeaders("Security-Server")) > 0),
			zap.Int("expires_seconds", registerExpiresSeconds(res)),
			zap.Bool("via_keep_present", viaKeepPresent),
			zap.String("via_keep", strings.TrimSpace(viaKeep)),
			zap.Bool("via_keep_negotiated", viaKeepPresent && strings.TrimSpace(viaKeep) != ""),
			zap.Duration("retry_after", registerRetryAfter(res)),
			zap.Int("min_expires", registerMinExpires(res)),
		)
		// On non-success, dump the full response (status line + headers + body) so the
		// P-CSCF's actual rejection reason (e.g. Warning header, Security-Server offer, or
		// body text) is visible. The inbound ESP is already decrypted in userspace, so this
		// plaintext is already in-process — we just hadn't been logging it.
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			raw := res.String()
			if len(raw) > 2048 {
				raw = raw[:2048] + "...(truncated)"
			}
			fields = append(fields, zap.String("res_raw", raw))
		}
	}
	s.logger.Info("IMS REGISTER 响应", fields...)
}

func (s *Service) logREGISTERError(op registerOperation, cseq uint32, auth bool, err error, elapsed time.Duration) {
	if s == nil || s.logger == nil || err == nil {
		return
	}
	s.logger.Warn("IMS REGISTER 传输失败",
		append(s.registerLogFields(op, cseq, auth,
			zap.Duration("elapsed", elapsed),
			zap.Int64("elapsed_ms", elapsed.Milliseconds()),
		), zap.Error(err))...,
	)
}

func (s *Service) logREGISTERChallenge(op registerOperation, cseq uint32, headerName string, res *sip.Response) {
	if s == nil || s.logger == nil {
		return
	}
	fields := s.registerLogFields(op, cseq, false,
		zap.String("challenge_header", strings.TrimSpace(headerName)),
		zap.Bool("security_server_present", res != nil && len(res.GetHeaders("Security-Server")) > 0),
	)
	s.logger.Info("IMS REGISTER 收到鉴权挑战", fields...)
}

func (s *Service) logREGISTERSuccess(op registerOperation, res *sip.Response) {
	if s == nil || s.logger == nil {
		return
	}
	expires := registerExpiresSeconds(res)
	fields := []zap.Field{
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.Int("code", 0),
		zap.Int("expires_seconds", expires),
		zap.String("next_refresh_in", registerRefreshDuration(expires).String()),
		zap.String("sip_security_mode", s.registerSecurityMode()),
		zap.String("verify", s.GetSecurityVerify()),
		zap.String("operation", op.String()),
	}
	if res != nil {
		fields[2] = zap.Int("code", res.StatusCode)
	}
	s.logger.Info("IMS REGISTER 成功", fields...)
}

func (s *Service) registerLogFields(op registerOperation, cseq uint32, auth bool, fields ...zap.Field) []zap.Field {
	out := []zap.Field{
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.Uint32("cseq", cseq),
		zap.Bool("auth", auth),
		zap.String("operation", op.String()),
	}
	return append(out, fields...)
}

func (s *Service) registerSecurityMode() string {
	if s == nil {
		return "none"
	}
	if s.IPSec3GPPInstalled() || s.GetSecurityVerify() != "" {
		return "ipsec3gpp"
	}
	return "none"
}

func registerExpiresSeconds(res *sip.Response) int {
	if res == nil {
		return 0
	}
	if h := res.GetHeader("Expires"); h != nil {
		if seconds, ok := parseHeaderSeconds(h.Value()); ok {
			return seconds
		}
	}
	for _, h := range res.GetHeaders("Contact") {
		if seconds, ok := parseHeaderParamSeconds(h.Value(), "expires"); ok {
			return seconds
		}
	}
	return 0
}

func parseHeaderSeconds(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if before, _, ok := strings.Cut(raw, ";"); ok {
		raw = strings.TrimSpace(before)
	}
	if before, _, ok := strings.Cut(raw, ","); ok {
		raw = strings.TrimSpace(before)
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func parseHeaderParamSeconds(raw, name string) (int, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, part := range strings.Split(raw, ";") {
		key, value, ok := strings.Cut(part, "=")
		if !ok || strings.ToLower(strings.TrimSpace(key)) != name {
			continue
		}
		return parseHeaderSeconds(strings.Trim(strings.TrimSpace(value), `"`))
	}
	return 0, false
}

func parseRegisterRetryHintsFromResponse(res *sip.Response) (time.Duration, int) {
	return registerRetryAfter(res), registerMinExpires(res)
}

func registerRetryAfter(res *sip.Response) time.Duration {
	if res == nil {
		return 0
	}
	header := res.GetHeader("Retry-After")
	if header == nil {
		return 0
	}
	seconds, ok := parseLeadingDeltaSeconds(header.Value())
	if !ok || seconds <= 0 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

func registerMinExpires(res *sip.Response) int {
	if res == nil {
		return 0
	}
	header := res.GetHeader("Min-Expires")
	if header == nil {
		return 0
	}
	seconds, ok := parseLeadingDeltaSeconds(header.Value())
	if !ok || seconds <= 0 {
		return 0
	}
	return seconds
}

func parseLeadingDeltaSeconds(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	end := 0
	for end < len(raw) && raw[end] >= '0' && raw[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, false
	}
	value, err := strconv.Atoi(raw[:end])
	if err != nil || value < 0 {
		return 0, false
	}
	return value, true
}

func registerRefreshDuration(expiresSeconds int) time.Duration {
	if expiresSeconds <= 0 {
		return 0
	}
	refreshSeconds := expiresSeconds * 4 / 5
	if refreshSeconds <= 0 {
		refreshSeconds = expiresSeconds
	}
	return time.Duration(refreshSeconds) * time.Second
}

func sipAddrForLog(host string, port int) string {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		host = "0.0.0.0"
	}
	if port <= 0 {
		port = 5060
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}
