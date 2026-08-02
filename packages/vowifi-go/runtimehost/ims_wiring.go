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
	sipCfg := ims.DefaultSIPMessageConfig()
	sipCfg.MCC = req.Profile.MCC
	sipCfg.MNC = req.Profile.MNC
	sipCfg.IMEI = req.Profile.IMEI
	if prepared != nil && strings.TrimSpace(prepared.Profile.IMSI) != "" {
		imsi = prepared.Profile.IMSI
		sipCfg.Domain = prepared.IMSIdentity.Domain
		if strings.TrimSpace(sipCfg.Domain) == "" {
			sipCfg.Domain = prepared.EffectiveCarrier.IMSDomain
		}
		sipCfg.PrivateIdentity = prepared.IMSIdentity.IMPI
		sipCfg.PublicIdentity = prepared.IMSIdentity.IMPU
		sipCfg.MCC = prepared.Profile.MCC
		sipCfg.MNC = prepared.Profile.MNC
		sipCfg.IMEI = prepared.Profile.IMEI
		sipCfg.DeviceModel = prepared.EffectiveCarrier.DeviceModel
		sipCfg.UserAgent = ims.ResolveUserAgentForModel(prepared.EffectiveCarrier.DeviceModel)
		applyIMSRegisterOverrides(&sipCfg, prepared.EffectiveCarrier.IMSRegister)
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
		zap.String("register_profile", "default"),
		zap.Bool("carrier_register_overrides", hasIMSRegisterOverrides(prepared)),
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

func applyIMSRegisterOverrides(cfg *ims.SIPMessageConfig, overrides carrier.IMSRegisterOverrides) {
	if cfg == nil {
		return
	}
	if overrides.ICSIRef != nil {
		cfg.ICSIRef = strings.TrimSpace(*overrides.ICSIRef)
	}
	if overrides.SupportedHeader != nil {
		cfg.SupportedHeader = strings.TrimSpace(*overrides.SupportedHeader)
	}
	if overrides.AllowHeader != nil {
		cfg.AllowHeader = strings.TrimSpace(*overrides.AllowHeader)
	}
	if overrides.SMSRoutingMethod != nil {
		cfg.SMSRoutingMethod = strings.TrimSpace(*overrides.SMSRoutingMethod)
	}
	if overrides.SMSRoutingGW != nil {
		cfg.SMSRoutingGW = strings.TrimSpace(*overrides.SMSRoutingGW)
	}
	if overrides.ContactAccessType != nil {
		cfg.ContactAccessType = strings.TrimSpace(*overrides.ContactAccessType)
	}
	if overrides.ContactUserMode != nil {
		cfg.ContactUserMode = strings.TrimSpace(*overrides.ContactUserMode)
	}
	if overrides.ContactParamOrder != nil {
		cfg.ContactParamOrder = append([]string(nil), overrides.ContactParamOrder...)
	}
	if overrides.ExpiresSeconds != nil {
		cfg.ExpiresSeconds = *overrides.ExpiresSeconds
	}
	if overrides.RegisterRouteMode != nil {
		cfg.RegisterRouteMode = strings.TrimSpace(*overrides.RegisterRouteMode)
	}
	if overrides.IncludePANIOnBootstrap != nil {
		cfg.IncludePANIOnBootstrap = *overrides.IncludePANIOnBootstrap
	}
	if overrides.SecAgreeMode != nil {
		cfg.SecAgreeMode = strings.TrimSpace(*overrides.SecAgreeMode)
	}
	if overrides.UsePlainDigestPlaceholder != nil {
		cfg.UsePlainDigestPlaceholder = *overrides.UsePlainDigestPlaceholder
	}
	if overrides.StrictSecurityServerOffer != nil {
		strict := *overrides.StrictSecurityServerOffer
		cfg.StrictSecurityServerOffer = &strict
	}
	if overrides.EnableInitialRejectFallback != nil {
		cfg.EnableInitialRejectFallback = *overrides.EnableInitialRejectFallback
	}
	if overrides.RegisterPolicy != nil {
		policy := overrides.RegisterPolicy
		cfg.RegisterPolicy = ims.RegisterPolicy{
			TemporaryStatusCodes:             append([]int(nil), policy.TemporaryStatusCodes...),
			ForbiddenStatusCodes:             append([]int(nil), policy.ForbiddenStatusCodes...),
			InitialRejectFallbackStatusCodes: append([]int(nil), policy.InitialRejectFallbackStatusCodes...),
		}
		if policy.TemporaryRetrySeconds != nil {
			cfg.RegisterPolicy.TemporaryRetrySeconds = *policy.TemporaryRetrySeconds
		}
	}
	if overrides.SecurityClientMechanisms != nil {
		cfg.SecurityClientMechanisms = securityMechanismsForStart(overrides.SecurityClientMechanisms)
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

func hasIMSRegisterOverrides(prepared *identity.PreparedSession) bool {
	return prepared != nil && prepared.EffectiveCarrier.IMSRegister.HasOverrides()
}

func registerPolicySourceForLog(cfg ims.SIPMessageConfig) string {
	if cfg.EnableInitialRejectFallback || cfg.RegisterPolicy.TemporaryRetrySeconds != 0 ||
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
