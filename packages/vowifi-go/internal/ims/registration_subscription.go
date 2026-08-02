package ims

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/imsheaders"
	"github.com/iniwex5/vowifi-go/internal/sipkit"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"go.uber.org/zap"
)

const (
	registrationEventName                 = "reg"
	registrationEventContentType          = "application/reginfo+xml"
	registrationSubscriptionTimeout       = 5 * time.Second
	defaultRegistrationRecoveryDelay      = 3 * time.Second
	registrationSubscriptionRefreshLeeway = 60 * time.Second
)

type registrationEventSubscription struct {
	SentAt    time.Time
	Expires   int
	RefreshAt time.Time
	LastCode  int
	LastError string
	InFlight  bool
}

type reginfoDocument struct {
	Registrations []reginfoRegistration `xml:"registration"`
}

type reginfoRegistration struct {
	AOR      string           `xml:"aor,attr"`
	ID       string           `xml:"id,attr"`
	State    string           `xml:"state,attr"`
	Contacts []reginfoContact `xml:"contact"`
}

type reginfoContact struct {
	ID      string `xml:"id,attr"`
	State   string `xml:"state,attr"`
	Event   string `xml:"event,attr"`
	Expires int    `xml:"expires,attr"`
	URI     string `xml:"uri"`
}

func (s *Service) SubscribeRegistration(ctx context.Context) error {
	if s == nil || !s.IsRegistered() {
		return ErrNotRegistered
	}
	if s.sipTx == nil {
		return ErrNoSIPTransport
	}
	if ctx == nil {
		ctx = context.Background()
	}

	eligible := false
	started := false
	s.updateRegistrationState(func(state *registrationState) {
		eligible = state.Registered && state.ContactRegistered
		if eligible && !state.Subscription.InFlight {
			state.Subscription.InFlight = true
			started = true
		}
	})
	if !eligible {
		return ErrNotRegistered
	}
	if !started {
		return nil
	}
	defer func() {
		s.updateRegistrationState(func(state *registrationState) {
			state.Subscription.InFlight = false
		})
	}()

	req, err := s.buildRegistrationSUBSCRIBE(s.nextSIPCSeq())
	if err != nil {
		s.recordSubscriptionFailure(err)
		return err
	}
	txCtx, cancel := context.WithTimeout(ctx, registrationSubscriptionTimeout)
	defer cancel()
	startedAt := time.Now()
	res, err := s.sipTx.Do(txCtx, req)
	if err != nil {
		s.recordSubscriptionFailure(err)
		s.logger.Warn("IMS SUBSCRIBE(reg) 发送失败",
			zap.String("trace_id", s.traceID),
			zap.String("device_id", s.deviceID),
			zap.Duration("elapsed", time.Since(startedAt)),
			zap.Error(err),
		)
		return err
	}
	if res == nil {
		err = errors.New("IMS SUBSCRIBE(reg) empty response")
		s.recordSubscriptionFailure(err)
		return err
	}
	if !res.IsSuccess() {
		err = fmt.Errorf("IMS SUBSCRIBE(reg) failed: %d %s", res.StatusCode, res.Reason)
		s.recordSubscriptionFailure(err)
		return err
	}

	expires := registerExpiresSeconds(res)
	if expires <= 0 {
		expires = s.requestedRegisterExpires()
	}
	s.recordSubscriptionSuccess(res.StatusCode, expires)
	s.logger.Info("IMS SUBSCRIBE(reg) 成功",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.Int("code", res.StatusCode),
		zap.Int("expires_seconds", expires),
		zap.Duration("elapsed", time.Since(startedAt)),
	)
	return nil
}

func (s *Service) buildRegistrationSUBSCRIBE(cseq uint32) (*sip.Request, error) {
	if s == nil {
		return nil, ErrNotRegistered
	}
	aor, err := s.registrationPublicAOR()
	if err != nil {
		return nil, err
	}
	localHost := strings.Trim(strings.TrimSpace(s.localHost), "[]")
	if localHost == "" {
		return nil, errors.New("IMS SUBSCRIBE local host unavailable")
	}
	localPort := s.localPort
	contactPort := s.registerContactPort()
	transport := strings.TrimSpace(s.transport)
	route := s.subscriptionRouteHeaderValue()
	if protected, ok := s.protectedSIPRoute(); ok {
		localPort = protected.LocalPortC
		contactPort = protected.LocalPortS
		transport = "tcp"
	}
	if localPort <= 0 {
		return nil, errors.New("IMS SUBSCRIBE local client port unavailable")
	}
	if transport == "" {
		transport = "udp"
	}

	contactUser := strings.TrimSpace(s.contactUser)
	if contactUser == "" {
		contactUser = aor.User
	}
	contact := sipkit.SIPURI(contactUser, localHost)
	contact.Port = contactPort
	contactParams := sip.NewParams()
	if imei := s.imeiForSIPInstance(); imei != "" {
		contactParams.Add("+sip.instance", quoteContactParamValue(imsheaders.NormalizeSipInstance(imei)))
	}

	headers := make([]sipkit.Header, 0, 10)
	if route != "" {
		headers = append(headers, sipkit.Header{Name: "Route", Value: route})
	}
	if s.secAgreeEnabled() {
		headers = append(headers,
			sipkit.Header{Name: "Require", Value: "sec-agree"},
			sipkit.Header{Name: "Proxy-Require", Value: "sec-agree"},
		)
	}
	if pani := s.pAccessNetworkInfo(); pani != "" {
		headers = append(headers, sipkit.Header{Name: "P-Access-Network-Info", Value: pani})
	}
	headers = append(headers, sipkit.Header{Name: "P-Preferred-Identity", Value: "<" + aor.String() + ">"})
	if verify := strings.TrimSpace(s.securityVerifyHeader); verify != "" {
		headers = append(headers, sipkit.Header{Name: "Security-Verify", Value: verify})
	}
	if userAgent := strings.TrimSpace(s.userAgent); userAgent != "" {
		headers = append(headers, sipkit.Header{Name: "User-Agent", Value: userAgent})
	}
	headers = append(headers,
		sipkit.Header{Name: "Expires", Value: strconv.Itoa(s.expiresSeconds)},
		sipkit.Header{Name: "Event", Value: registrationEventName},
		sipkit.Header{Name: "Accept", Value: registrationEventContentType},
	)

	return sipkit.BuildIMSRequest(sipkit.IMSRequestConfig{
		Method:        sip.SUBSCRIBE,
		RequestURI:    aor,
		From:          aor,
		To:            aor,
		Contact:       contact,
		ContactParams: contactParams,
		CallID:        newSubscriptionCallID(),
		CSeq:          cseq,
		LocalHost:     localHost,
		LocalPort:     localPort,
		Transport:     transport,
		Headers:       headers,
	})
}

func (s *Service) handleInboundNOTIFYFromTransport(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	if req == nil {
		return nil, errors.New("IMS NOTIFY request is nil")
	}
	res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
	eventValue := headerValue(req, "Event")
	contentType := headerValue(req, "Content-Type")
	subscriptionState := headerValue(req, "Subscription-State")
	callID := headerValue(req, "Call-ID")

	var summary string
	var ownContactTerminated bool
	if strings.Contains(strings.ToLower(eventValue), registrationEventName) &&
		strings.Contains(strings.ToLower(contentType), "reginfo+xml") && len(req.Body()) > 0 {
		doc, err := parseReginfoXML(req.Body())
		if err != nil {
			s.logger.Warn("IMS NOTIFY reginfo 解析失败",
				zap.String("trace_id", s.traceID),
				zap.String("device_id", s.deviceID),
				zap.String("call_id", callID),
				zap.Error(err),
			)
		} else {
			if learned := extractReginfoAOR(doc); learned != "" {
				s.setAssociatedPublicAOR(learned)
			}
			summary = summarizeReginfo(doc)
			ownContactTerminated = s.isOwnContactTerminated(doc)
		}
	}

	if ownContactTerminated {
		s.updateRegistrationState(func(state *registrationState) {
			state.ContactRegistered = false
			state.SMSReady = false
		})
		s.clearRegisterAuthorization()
		s.logger.Warn("IMS 注册事件显示本机 Contact 已终止，将重新注册",
			zap.String("trace_id", s.traceID),
			zap.String("device_id", s.deviceID),
			zap.String("call_id", callID),
		)
		s.scheduleRegistrationRecovery()
	} else if strings.HasPrefix(strings.ToLower(strings.TrimSpace(subscriptionState)), "terminated") {
		s.clearRegistrationSubscription()
		s.signalLifecycleWake()
	}

	if s.dispatch != nil {
		s.dispatch.Dispatch(ctx, eventhost.Generic{
			DevID: s.deviceID,
			Kind:  "ims_notify",
			Data: map[string]any{
				"event":                  eventValue,
				"subscription_state":     subscriptionState,
				"call_id":                callID,
				"reginfo":                summary,
				"own_contact_terminated": ownContactTerminated,
			},
		})
	}
	return res, nil
}

func parseReginfoXML(body []byte) (reginfoDocument, error) {
	var doc reginfoDocument
	if err := xml.Unmarshal(body, &doc); err != nil {
		return reginfoDocument{}, err
	}
	return doc, nil
}

func extractReginfoAOR(doc reginfoDocument) string {
	var first string
	for _, registration := range doc.Registrations {
		aor := strings.TrimSpace(registration.AOR)
		if aor == "" {
			continue
		}
		if first == "" {
			first = aor
		}
		uri, err := parseRegistrationAOR(aor, "")
		if err == nil && strings.HasPrefix(uri.User, "+") {
			return uri.String()
		}
	}
	return first
}

func summarizeReginfo(doc reginfoDocument) string {
	registrations := len(doc.Registrations)
	contacts, active, terminated := 0, 0, 0
	for _, registration := range doc.Registrations {
		for _, contact := range registration.Contacts {
			contacts++
			switch strings.ToLower(strings.TrimSpace(contact.State)) {
			case "active", "registered":
				active++
			case "terminated":
				terminated++
			}
		}
	}
	return fmt.Sprintf("registrations=%d contacts=%d active=%d terminated=%d", registrations, contacts, active, terminated)
}

func (s *Service) isOwnContactTerminated(doc reginfoDocument) bool {
	if s == nil {
		return false
	}
	contactID := strings.TrimSpace(s.contactUser)
	localHost := strings.Trim(strings.TrimSpace(s.localHost), "[]")
	matched, active, terminated := false, false, false
	for _, registration := range doc.Registrations {
		for _, contact := range registration.Contacts {
			uri := strings.TrimSpace(contact.URI)
			isOwn := contactID != "" && strings.EqualFold(strings.TrimSpace(contact.ID), contactID)
			if !isOwn && localHost != "" {
				isOwn = strings.Contains(strings.ToLower(uri), strings.ToLower(localHost))
			}
			if !isOwn {
				continue
			}
			matched = true
			switch strings.ToLower(strings.TrimSpace(contact.State)) {
			case "active", "registered":
				active = true
			case "terminated":
				terminated = true
			}
		}
	}
	return matched && terminated && !active
}

func (s *Service) registrationPublicAOR() (sip.Uri, error) {
	if s == nil {
		return sip.Uri{}, ErrNotRegistered
	}
	raw := s.registrationStateSnapshot().AssociatedPublicAOR
	if strings.TrimSpace(raw) == "" {
		raw = s.publicID
	}
	if strings.TrimSpace(raw) == "" {
		raw = s.imsi
	}
	return parseRegistrationAOR(raw, s.registerRealm())
}

func parseRegistrationAOR(raw, fallbackDomain string) (sip.Uri, error) {
	v := strings.TrimSpace(raw)
	if start := strings.IndexByte(v, '<'); start >= 0 {
		if end := strings.IndexByte(v[start+1:], '>'); end >= 0 {
			v = strings.TrimSpace(v[start+1 : start+1+end])
		}
	}
	v = strings.TrimSpace(strings.Trim(v, "<>"))
	if v == "" {
		return sip.Uri{}, errors.New("IMS registration public AOR unavailable")
	}
	lower := strings.ToLower(v)
	if strings.HasPrefix(lower, "tel:") {
		v = strings.TrimSpace(v[4:])
		if end := strings.IndexAny(v, ";?"); end >= 0 {
			v = strings.TrimSpace(v[:end])
		}
		lower = strings.ToLower(v)
	}
	if strings.HasPrefix(lower, "sip:") || strings.HasPrefix(lower, "sips:") {
		var uri sip.Uri
		if err := sip.ParseUri(v, &uri); err != nil {
			return sip.Uri{}, err
		}
		if strings.TrimSpace(uri.Host) == "" {
			return sip.Uri{}, errors.New("IMS registration public AOR host unavailable")
		}
		return uri, nil
	}
	if at := strings.LastIndexByte(v, '@'); at > 0 {
		v = "sip:" + v
		var uri sip.Uri
		if err := sip.ParseUri(v, &uri); err != nil {
			return sip.Uri{}, err
		}
		return uri, nil
	}
	domain := strings.TrimSpace(fallbackDomain)
	if domain == "" {
		return sip.Uri{}, errors.New("IMS registration public AOR domain unavailable")
	}
	return sipkit.SIPURI(v, domain), nil
}

func (s *Service) subscriptionRouteHeaderValue() string {
	if protected, ok := s.protectedSIPRoute(); ok && protected.RemoteIP != "" && protected.RemotePortS > 0 {
		route := sipkit.RouteURI(protected.RemoteIP, protected.RemotePortS, "")
		return "<" + route.String() + ">"
	}
	for _, route := range s.registerRouteSetSnapshot() {
		if route = strings.TrimSpace(route); route != "" {
			return route
		}
	}
	return ""
}

func (s *Service) setAssociatedPublicAOR(raw string) {
	if s == nil {
		return
	}
	uri, err := parseRegistrationAOR(raw, s.registerRealm())
	if err != nil {
		return
	}
	s.updateRegistrationState(func(state *registrationState) {
		state.AssociatedPublicAOR = uri.String()
	})
}

func associatedPublicAOR(res *sip.Response, domain string) string {
	if res == nil {
		return ""
	}
	var fallback string
	for _, h := range res.GetHeaders("P-Associated-URI") {
		raw := strings.TrimSpace(h.Value())
		uri, err := parseRegistrationAOR(raw, domain)
		if err != nil {
			continue
		}
		if fallback == "" {
			fallback = uri.String()
		}
		if strings.HasPrefix(uri.User, "+") {
			return uri.String()
		}
	}
	for _, h := range res.GetHeaders("P-Associated-MSISDN") {
		if number := imsheaders.ExtractPhoneFromAssociatedMSISDN(h.Value()); number != "" {
			uri := sipkit.SIPURI(number, domain)
			return uri.String()
		}
	}
	return fallback
}

func (s *Service) nextSIPCSeq() uint32 {
	return s.sipCSeq.Add(1)
}
