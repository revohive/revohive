package ims

import (
	"context"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/imsheaders"
	"github.com/iniwex5/vowifi-go/internal/sipkit"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
)

func (s *Service) acceptREGISTER200(ctx context.Context, res *sip.Response) {
	first := s.recordRegisterSuccess(res)
	s.configureRegistrationKeepalive(res)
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
	if s == nil || !s.registrationStateSnapshot().Registered {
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
