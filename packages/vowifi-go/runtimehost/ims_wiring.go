package runtimehost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/iniwex5/vowifi-go/internal/ims"
	"github.com/iniwex5/vowifi-go/internal/siptransport"
	"github.com/iniwex5/vowifi-go/internal/swu"
	"github.com/iniwex5/vowifi-go/runtimehost/carrier"
	"github.com/iniwex5/vowifi-go/runtimehost/identity"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	swusim "github.com/iniwex5/vowifi-go/simauth"
	"go.uber.org/zap"
)

type swuStartConnector func(context.Context, *swu.Config, *zap.Logger) (*swu.Session, error)

var connectSWUForStart swuStartConnector = connectSWUUDP

type imsServiceFactory func(StartRequest, *identity.PreparedSession, *swu.Config, *swu.Session) (messaging.Service, error)

var newIMSServiceForStart imsServiceFactory = defaultIMSServiceForStart

type sipTransportFactory func(StartRequest, *identity.PreparedSession, *swu.Config, *swu.Session, ims.SIPMessageConfig) (ims.SIPTransport, error)

var newSIPTransportForStart sipTransportFactory = defaultSIPTransportForStart

func defaultIMSServiceForStart(req StartRequest, prepared *identity.PreparedSession, swuCfg *swu.Config, session *swu.Session) (messaging.Service, error) {
	imsi := strings.TrimSpace(req.Profile.IMSI)
	sipCfg := ims.SIPMessageConfig{
		MCC:  req.Profile.MCC,
		MNC:  req.Profile.MNC,
		IMEI: req.Profile.IMEI,
	}
	if prepared != nil && strings.TrimSpace(prepared.Profile.IMSI) != "" {
		imsi = prepared.Profile.IMSI
		sipCfg.Domain = prepared.IMSIdentity.Domain
		if strings.TrimSpace(sipCfg.Domain) == "" {
			sipCfg.Domain = prepared.EffectiveCarrier.IMSDomain
		}
		if strings.TrimSpace(sipCfg.Domain) == "" {
			sipCfg.Domain = prepared.EffectiveCarrier.IMSRealm
		}
		sipCfg.PrivateIdentity = prepared.IMSIdentity.IMPI
		sipCfg.PublicIdentity = prepared.IMSIdentity.IMPU
		sipCfg.MCC = prepared.Profile.MCC
		sipCfg.MNC = prepared.Profile.MNC
		sipCfg.IMEI = prepared.Profile.IMEI
		sipCfg.DeviceModel = prepared.EffectiveCarrier.DeviceModel
		sipCfg.UserAgent = ims.ResolveUserAgentForModel(prepared.EffectiveCarrier.DeviceModel)
		tpl := prepared.EffectiveCarrier.IMSRegisterTemplate
		if strings.TrimSpace(tpl.ID) == "" {
			applyDefaultIMSRegisterProfile(&sipCfg, imsi)
		}
		applyIMSRegisterTemplate(&sipCfg, tpl)
	}
	if prepared == nil {
		applyDefaultIMSRegisterProfile(&sipCfg, imsi)
	}
	if sipCfg.LocalPort <= 0 {
		sipCfg.LocalPort = ims.GenerateRandomSIPPort()
	}
	ipStack := ""
	if prepared != nil {
		ipStack = prepared.EffectiveCarrier.IPStack
	}
	if localHost, registrars := imsSIPNetworkForStart(session, ipStack); localHost != "" {
		sipCfg.LocalHost = localHost
		sipCfg.RegistrarCandidates = registrars
		if len(registrars) > 0 {
			sipCfg.RemoteAddr = registrars[0]
		}
	}
	if sipCfg.Transport == "" {
		sipCfg.Transport = "udp"
	}
	logger := currentLogger()
	var akaProvider swusim.AKAProvider
	if req.SIM != nil {
		akaProvider = req.SIM.runtimeSIMAdapter()
	}
	if newSIPTransportForStart == nil {
		return nil, errors.New("IMS SIP transport factory unavailable")
	}
	sipTx, err := newSIPTransportForStart(req, prepared, swuCfg, session, sipCfg)
	if err != nil {
		return nil, err
	}
	applyRegistrarCandidatesFromTransport(&sipCfg, sipTx)
	registerRoute := ims.DefaultRegisterRoute(sipCfg.RemoteAddr, sipCfg.Transport)
	if strings.EqualFold(strings.TrimSpace(sipCfg.RegisterRouteMode), "omit") {
		registerRoute = ""
	}
	logger.Info("IMS Core 正在启动",
		zap.String("trace_id", req.TraceID),
		zap.String("device_id", req.DeviceID),
		zap.String("addr", imsCoreAddrForLog(sipCfg.LocalHost, sipCfg.LocalPort)),
		zap.String("remote", sipCfg.RemoteAddr),
		zap.String("transport", sipCfg.Transport),
		zap.String("user_agent", firstNonEmpty(sipCfg.UserAgent, ims.ResolveUserAgentForModel(sipCfg.DeviceModel))),
		zap.String("route", registerRoute),
		zap.String("preset_id", imsPresetIDForLog(prepared)),
		zap.String("register_template", imsRegisterTemplateForLog(prepared)),
		zap.String("register_policy", firstNonEmpty(sipCfg.RegisterPolicy.ID, "default")),
		zap.String("register_policy_source", registerPolicySourceForLog(sipCfg)),
		zap.Bool("strict_security_server_offer", sipCfg.StrictSecurityServerOffer != nil && *sipCfg.StrictSecurityServerOffer),
		zap.Strings("registrar_candidates", sipCfg.RegistrarCandidates),
	)
	ipsecInstaller, ok := sipTx.(ims.IPSec3GPPInstaller)
	if !ok {
		return nil, errors.New("IMS SIP transport does not implement IPsec3GPP installation")
	}
	return ims.NewService(ims.Config{
		DeviceID:           req.DeviceID,
		TraceID:            req.TraceID,
		IMSI:               imsi,
		SMSC:               firstNonEmpty(preparedProfileSMSC(prepared), req.Profile.SMSC),
		DeliveryStore:      req.DeliveryStore,
		Dispatch:           req.Dispatch,
		SIPTransport:       sipTx,
		SIM:                akaProvider,
		IPSec3GPPInstaller: ipsecInstaller,
		Logger:             logger,
		RegisterErrorHandler: func(err error) {
			if err == nil {
				return
			}
			logger.Warn("IMS REGISTER 失败，将按重试间隔继续",
				zap.String("trace_id", req.TraceID),
				zap.String("device_id", req.DeviceID),
				zap.Error(err),
			)
		},
		ReconnectHandler: req.ReconnectHandler,
		SIP:              sipCfg,
	}), nil
}

func applyDefaultIMSRegisterProfile(cfg *ims.SIPMessageConfig, imsi string) {
	if cfg == nil {
		return
	}
	cfg.SupportedHeader = "path, sec-agree"
	cfg.ContactAccessType = "wlan1"
	cfg.ContactUserMode = "uuid"
	cfg.ExpiresSeconds = 600000
	cfg.RegisterRouteMode = "omit"
	cfg.IncludePANIAuthenticated = true
	cfg.UsePlainDigestPlaceholder = true
	if imei := ims.GenerateStableIMEI(imsi, cfg.IMEI, cfg.DeviceModel); imei != "" {
		cfg.IMEI = imei
	}
}

func applyIMSRegisterTemplate(cfg *ims.SIPMessageConfig, tpl carrier.IMSRegisterTemplate) {
	if cfg == nil {
		return
	}
	if v := strings.TrimSpace(tpl.ICSIRef); v != "" {
		cfg.ICSIRef = v
	}
	if v := strings.TrimSpace(tpl.SupportedHeader); v != "" {
		cfg.SupportedHeader = v
	}
	if v := strings.TrimSpace(tpl.AllowHeader); v != "" {
		cfg.AllowHeader = v
	}
	if v := strings.TrimSpace(tpl.SMSRoutingMethod); v != "" {
		cfg.SMSRoutingMethod = v
	}
	if v := strings.TrimSpace(tpl.SMSRoutingGW); v != "" {
		cfg.SMSRoutingGW = v
	}
	if v := strings.TrimSpace(tpl.ContactAccessType); v != "" {
		cfg.ContactAccessType = v
	}
	if v := strings.TrimSpace(tpl.ContactUserMode); v != "" {
		cfg.ContactUserMode = v
	}
	if len(tpl.ContactParamOrder) > 0 {
		cfg.ContactParamOrder = append([]string(nil), tpl.ContactParamOrder...)
	}
	if tpl.ExpiresSeconds > 0 {
		cfg.ExpiresSeconds = tpl.ExpiresSeconds
	}
	if v := strings.TrimSpace(tpl.RegisterRouteMode); v != "" {
		cfg.RegisterRouteMode = v
	}
	if tpl.IncludePANIAuthenticated {
		cfg.IncludePANIAuthenticated = true
	}
	if v := strings.TrimSpace(tpl.SecAgreeMode); v != "" {
		cfg.SecAgreeMode = v
	}
	if tpl.UsePlainDigestPlaceholder {
		cfg.UsePlainDigestPlaceholder = true
	}
	if tpl.StrictSecurityServerOffer != nil {
		strict := *tpl.StrictSecurityServerOffer
		cfg.StrictSecurityServerOffer = &strict
	}
	if tpl.EnableInitialRejectFallback {
		cfg.EnableInitialRejectFallback = true
	}
	cfg.RegisterPolicy = ims.RegisterPolicy{
		ID:                               strings.TrimSpace(tpl.RegisterPolicy.ID),
		TemporaryStatusCodes:             append([]int(nil), tpl.RegisterPolicy.TemporaryStatusCodes...),
		ForbiddenStatusCodes:             append([]int(nil), tpl.RegisterPolicy.ForbiddenStatusCodes...),
		InitialRejectFallbackStatusCodes: append([]int(nil), tpl.RegisterPolicy.InitialRejectFallbackStatusCodes...),
		TemporaryRetrySeconds:            tpl.RegisterPolicy.TemporaryRetrySeconds,
	}
	if len(tpl.SecurityClientMechanisms) > 0 {
		cfg.SecurityClientMechanisms = securityMechanismsForStart(tpl.SecurityClientMechanisms)
	}
}

func defaultSIPTransportForStart(req StartRequest, _ *identity.PreparedSession, _ *swu.Config, session *swu.Session, sipCfg ims.SIPMessageConfig) (ims.SIPTransport, error) {
	return siptransport.NewSIPNetworkTransport(sipNetworkTransportConfigForStart(req, session, sipCfg))
}

func sipNetworkTransportConfigForStart(req StartRequest, session *swu.Session, sipCfg ims.SIPMessageConfig) siptransport.SIPNetworkTransportConfig {
	cfg := siptransport.SIPNetworkTransportConfig{
		UserAgent:           firstNonEmpty(sipCfg.UserAgent, ims.ResolveUserAgentForModel(sipCfg.DeviceModel)),
		LocalHost:           sipCfg.LocalHost,
		LocalPort:           sipCfg.LocalPort,
		RemoteAddr:          firstNonEmpty(sipCfg.RemoteAddr, firstRegistrarForStart(session)),
		RegistrarCandidates: append([]string(nil), sipCfg.RegistrarCandidates...),
		RegistrarDomain:     sipCfg.Domain,
		Timeout:             30 * time.Second,
		Diagnostics: siptransport.SIPDiagnosticConfig{
			Mode:         siptransport.SIPDiagnosticMode(req.SIPDiagnostics.Mode),
			Path:         req.SIPDiagnostics.Path,
			MaxFileBytes: req.SIPDiagnostics.MaxFileBytes,
			MaxBackups:   req.SIPDiagnostics.MaxBackups,
		},
		Logger: currentLogger().With(
			zap.String("trace_id", req.TraceID),
			zap.String("device_id", req.DeviceID),
		),
	}
	if req.Proxy != nil && req.Proxy.Enabled {
		cfg.MTU = socks5InnerMTU
	}
	if session != nil {
		cfg.InnerPacketEndpoint = session.InnerPacketEndpoint()
		cfg.DNSServers = append([]net.IP(nil), session.CPConfig().DNS...)
	}
	return cfg
}

type sipRegistrarCandidateProvider interface {
	RegistrarCandidates() []string
}

func applyRegistrarCandidatesFromTransport(cfg *ims.SIPMessageConfig, transport ims.SIPTransport) {
	if cfg == nil || transport == nil {
		return
	}
	provider, ok := transport.(sipRegistrarCandidateProvider)
	if !ok {
		return
	}
	candidates := provider.RegistrarCandidates()
	if len(candidates) == 0 {
		return
	}
	cfg.RegistrarCandidates = append([]string(nil), candidates...)
	cfg.RemoteAddr = candidates[0]
}

func securityMechanismsForStart(in []carrier.IPSec3GPPSecurityMechanism) []ims.SecurityMechanism {
	if len(in) == 0 {
		return nil
	}
	out := make([]ims.SecurityMechanism, 0, len(in))
	for _, mech := range in {
		out = append(out, ims.SecurityMechanism{
			Alg:  mech.Alg,
			EAlg: mech.EAlg,
			Prot: mech.Prot,
			Mode: mech.Mode,
		})
	}
	return out
}

func imsCoreAddrForLog(host string, port int) string {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		host = "0.0.0.0"
	}
	if port <= 0 {
		port = 5060
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}

func imsPresetIDForLog(prepared *identity.PreparedSession) string {
	if prepared == nil {
		return ""
	}
	return strings.TrimSpace(prepared.EffectiveCarrier.PresetID)
}

func imsRegisterTemplateForLog(prepared *identity.PreparedSession) string {
	if prepared == nil {
		return "defaultIMSRegisterTemplate"
	}
	id := strings.TrimSpace(prepared.EffectiveCarrier.IMSRegisterTemplate.ID)
	if id == "" {
		return "defaultIMSRegisterTemplate"
	}
	return id
}

func registerPolicySourceForLog(cfg ims.SIPMessageConfig) string {
	if strings.TrimSpace(cfg.RegisterPolicy.ID) != "" || cfg.EnableInitialRejectFallback ||
		len(cfg.RegisterPolicy.TemporaryStatusCodes) > 0 || len(cfg.RegisterPolicy.ForbiddenStatusCodes) > 0 ||
		len(cfg.RegisterPolicy.InitialRejectFallbackStatusCodes) > 0 {
		return "carrier"
	}
	return "default"
}

func preparedProfileSMSC(prepared *identity.PreparedSession) string {
	if prepared == nil {
		return ""
	}
	return strings.TrimSpace(prepared.Profile.SMSC)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
