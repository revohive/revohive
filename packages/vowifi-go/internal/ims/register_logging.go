package ims

import (
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	"go.uber.org/zap"
)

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
			zap.Int("warning_count", len(res.GetHeaders("Warning"))),
			zap.Int("reason_header_count", len(res.GetHeaders("Reason"))),
			zap.Int("body_bytes", len(res.Body())),
			zap.Int("expires_seconds", registerExpiresSeconds(res)),
			zap.Bool("via_keep_present", viaKeepPresent),
			zap.String("via_keep", strings.TrimSpace(viaKeep)),
			zap.Bool("via_keep_negotiated", viaKeepPresent && strings.TrimSpace(viaKeep) != ""),
			zap.Duration("retry_after", registerRetryAfter(res)),
			zap.Int("min_expires", registerMinExpires(res)),
		)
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
