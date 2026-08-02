package imscore

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/emiago/sipgo/sip"
	swusim "github.com/iniwex5/vowifi-go/engine/sim"
	"github.com/iniwex5/vowifi-go/internal/vowifi/imsheaders"
	"github.com/iniwex5/vowifi-go/internal/vowifi/sipkit"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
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

func (s *Service) Register(ctx context.Context) error {
	if s == nil {
		return ErrNotRegistered
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.sipTx == nil {
		return ErrNoSIPTransport
	}

	req, err := s.buildREGISTER("", 1)
	if err != nil {
		return err
	}
	res, err := s.sipTx.Do(ctx, req)
	if err != nil {
		return err
	}
	if res == nil {
		return errors.New("IMS REGISTER empty response")
	}
	if res.IsSuccess() {
		if verify := securityVerifyHeaderValue(res); verify != "" {
			s.securityVerifyHeader = verify
		}
		s.acceptREGISTER200(ctx, res)
		return nil
	}
	if res.StatusCode != sip.StatusUnauthorized && res.StatusCode != sip.StatusProxyAuthRequired {
		return fmt.Errorf("IMS REGISTER failed: %d %s", res.StatusCode, res.Reason)
	}

	authHeaderName, challenge := authenticationChallenge(res)
	if challenge == "" {
		return errors.New("missing auth header in 401/407")
	}
	if verify := securityVerifyHeaderValue(res); verify != "" {
		s.securityVerifyHeader = verify
	}
	auth, err := ProcessAKAChallenge(challenge, AKAChallengeInput{
		Username: s.privateIdentityUser(),
		Realm:    s.registerRealm(),
		Method:   string(sip.REGISTER),
		URI:      req.Recipient.String(),
		SIM:      s.sim,
	})
	if err != nil {
		return err
	}
	if err := s.installIPSec3GPP(ctx, auth); err != nil {
		return err
	}
	authReq, err := s.buildREGISTER(auth.Authorization, 2)
	if err != nil {
		return err
	}
	if authHeaderName == "Proxy-Authenticate" {
		authReq.RemoveHeader("Authorization")
		authReq.AppendHeader(sip.NewHeader("Proxy-Authorization", auth.Authorization))
	}
	authRes, err := s.sipTx.Do(ctx, authReq)
	if err != nil {
		return err
	}
	if authRes == nil {
		return errors.New("IMS REGISTER(auth) empty response")
	}
	if !authRes.IsSuccess() {
		return fmt.Errorf("IMS REGISTER(auth) failed: %d %s", authRes.StatusCode, authRes.Reason)
	}
	if verify := securityVerifyHeaderValue(authRes); verify != "" {
		s.securityVerifyHeader = verify
	}
	s.acceptREGISTER200(ctx, authRes)
	return nil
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

func (s *Service) buildREGISTER(authorization string, cseq uint32) (*sip.Request, error) {
	domain := s.registerRealm()
	if domain == "" {
		return nil, errors.New("IMS domain is empty")
	}
	user := s.publicIdentityUser()
	localHost := s.localHost
	if localHost == "" {
		localHost = "0.0.0.0"
	}
	contact := sipkit.SIPURI(user, localHost)
	contactParams := sip.NewParams()
	contactParams.Add("+g.3gpp.smsip", "")
	if imei := s.imeiForSIPInstance(); imei != "" {
		contactParams.Add("+sip.instance", imsheaders.NormalizeSipInstance(imei))
	}

	headers := make([]sipkit.Header, 0, 8)
	if s.supportedHeader != "" {
		headers = append(headers, sipkit.Header{Name: "Supported", Value: s.supportedHeader})
	}
	if s.allowHeader != "" {
		headers = append(headers, sipkit.Header{Name: "Allow", Value: s.allowHeader})
	}
	headers = append(headers, sipkit.Header{Name: "Expires", Value: "3600"})
	if authorization != "" {
		headers = append(headers, sipkit.Header{Name: "Authorization", Value: authorization})
	}
	if securityClient := s.securityClientHeaderValue(); securityClient != "" {
		headers = append(headers, sipkit.Header{Name: "Security-Client", Value: securityClient})
	}
	if s.secAgreeEnabled() {
		if securityVerify := strings.TrimSpace(s.securityVerifyHeader); securityVerify != "" {
			headers = append(headers, sipkit.Header{Name: "Security-Verify", Value: securityVerify})
		}
	}
	if pani := s.pAccessNetworkInfo(); pani != "" {
		headers = append(headers, sipkit.Header{Name: "P-Access-Network-Info", Value: pani})
	}
	return sipkit.BuildIMSRequest(sipkit.IMSRequestConfig{
		Method:        sip.REGISTER,
		RequestURI:    sipkit.SIPURI("", domain),
		From:          sipkit.SIPURI(user, domain),
		To:            sipkit.SIPURI(user, domain),
		Contact:       contact,
		ContactParams: contactParams,
		CSeq:          cseq,
		LocalHost:     localHost,
		LocalPort:     s.localPort,
		Transport:     s.transport,
		Headers:       headers,
	})
}

func (s *Service) acceptREGISTER200(ctx context.Context, res *sip.Response) {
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
}

func (s *Service) IsRegistered() bool {
	return s != nil && s.registered.Load()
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
