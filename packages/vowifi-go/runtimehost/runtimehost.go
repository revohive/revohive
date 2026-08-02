package runtimehost

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/iniwex5/vowifi-go/engine/ikev2"
	"github.com/iniwex5/vowifi-go/engine/ipsec"
	swusim "github.com/iniwex5/vowifi-go/engine/sim"
	"github.com/iniwex5/vowifi-go/engine/swu"
	"github.com/iniwex5/vowifi-go/internal/vowifi/imscore"
	"github.com/iniwex5/vowifi-go/runtimehost/carrier"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/identity"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/runtimehost/voicehost"
	proxytransport "github.com/iniwex5/vowifi-go/transport/socks5"
	"go.uber.org/zap"
)

var (
	ErrNotImplemented = errors.New("vowifi-go runtimehost: not implemented")
	ErrAPDUBusy       = errors.New("apdu busy")
)

type traceIDKey struct{}

var loggerMu sync.RWMutex
var runtimeLogger *zap.Logger

func SetLogger(l *zap.Logger) {
	loggerMu.Lock()
	runtimeLogger = l
	loggerMu.Unlock()
}

func currentLogger() *zap.Logger {
	loggerMu.RLock()
	defer loggerMu.RUnlock()
	if runtimeLogger == nil {
		return zap.NewNop()
	}
	return runtimeLogger
}

func NewTraceID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func WithTraceID(ctx context.Context, id string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, traceIDKey{}, id)
}

func TraceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(traceIDKey{}).(string)
	return v
}

type Phase string

const (
	PhaseInit     Phase = "init"
	PhaseSIMReady Phase = "sim_ready"
	PhaseReady    Phase = "ready"
	PhaseStopped  Phase = "stopped"
)

type StartMode string

const StartModeMain StartMode = "main"

const DataplaneModeUserspace = "userspace"

// socks5InnerMTU reserves enough room for ESP, the largest SOCKS5 UDP address
// header, and an IPv6 outer path without relying on IP fragmentation.
const socks5InnerMTU = 1340

type SIPDiagnostics struct {
	Mode         string
	Path         string
	MaxFileBytes int64
	MaxBackups   int
}

type ProxyConfig struct {
	ID         string
	Addr       string
	Username   string
	Password   string
	DNSServers []string
	Enabled    bool
}

type SessionConfig struct {
	DeviceID    string
	TraceID     string
	NetworkMode string
	Proxy       *ProxyConfig
}

type State struct {
	DeviceID       string
	Phase          Phase
	DataplaneMode  string
	SIMReady       bool
	AccessReady    bool
	TunnelReady    bool
	IMSReady       bool
	SMSReady       bool
	RegStatus      int
	RegStatusText  string
	NetworkMode    string
	LastErrorClass string
	LastError      string
	LastReason     string
	UpdatedAt      time.Time
}

type Event struct {
	Type  string
	State State
	Time  time.Time
	Data  map[string]any
}

type Observer interface {
	OnRuntimeHostEvent(ctx context.Context, ev Event)
}

type ObserverFunc func(context.Context, Event)

func (f ObserverFunc) OnRuntimeHostEvent(ctx context.Context, ev Event) {
	if f != nil {
		f(ctx, ev)
	}
}

type Service = messaging.Service

type Modem interface {
	DeviceID() string
	IsHealthy() bool
	IsSimInserted() bool
	QuerySIMInserted() (bool, error)
	GetRegStatus() (int, string)
	GetNetworkMode() string
	ExecuteATSilent(cmd string, timeout time.Duration) (string, error)
	OpenLogicalChannel(aid string) (int, error)
	CloseLogicalChannel(channel int) error
	TransmitAPDU(channel int, hexAPDU string) (string, error)
	Stop()
}

type SIMAdapter interface {
	runtimeSIMAdapter() swusim.AKAProvider
}

type simAdapter struct {
	provider swusim.AKAProvider
}

func NewReaderSIMAdapter(p swusim.AKAProvider) SIMAdapter {
	if p == nil {
		return nil
	}
	return &simAdapter{provider: p}
}

func (a *simAdapter) runtimeSIMAdapter() swusim.AKAProvider {
	if a == nil {
		return nil
	}
	return a.provider
}

type ModemAccess interface {
	identity.ModemAccess
	runtimeModemAccess() Modem
}

type modemAccessAdapter struct {
	modem Modem
}

func NewModemAccessAdapter(m Modem) ModemAccess {
	if m == nil {
		return nil
	}
	return &modemAccessAdapter{modem: m}
}

func (a *modemAccessAdapter) runtimeModemAccess() Modem {
	if a == nil {
		return nil
	}
	return a.modem
}

func (a *modemAccessAdapter) Capabilities() identity.AccessCapabilities {
	if a == nil || a.modem == nil {
		return identity.AccessCapabilities{}
	}
	caps := identity.AccessCapabilities{
		LogicalChannel: true,
		APDU:           true,
	}
	if _, ok := a.modem.(interface {
		GetISIMIdentity() (identity.Identity, error)
	}); ok {
		caps.IMSIdentityProvider = true
	}
	return caps
}

func (a *modemAccessAdapter) IMSIdentityProvider() identity.IdentityProvider {
	if a == nil || a.modem == nil {
		return nil
	}
	return identityProviderAdapter{modem: a.modem}
}

type identityProviderAdapter struct {
	modem Modem
}

func (a identityProviderAdapter) GetISIMIdentity() (identity.Identity, error) {
	if a.modem == nil {
		return identity.Identity{}, errors.New("modem unavailable")
	}
	if provider, ok := a.modem.(interface {
		GetISIMIdentity() (identity.Identity, error)
	}); ok {
		return provider.GetISIMIdentity()
	}
	return identity.ReadISIMIdentity(a.modem)
}

type StartRequest struct {
	Mode             StartMode
	DeviceID         string
	TraceID          string
	Profile          identity.Profile
	Prepared         *identity.PreparedSession
	NetworkMode      string
	VoiceGateway     *voicehost.Gateway
	SIM              SIMAdapter
	Access           ModemAccess
	SIPDiagnostics   SIPDiagnostics
	Proxy            *ProxyConfig
	DeliveryStore    messaging.DeliveryStore
	Dispatch         eventhost.Dispatcher
	BeforeStart      func(context.Context, SessionConfig) error
	ShouldRun        func() bool
	ReconnectHandler func(string)
}

type Instance struct {
	lifecycleOnce  sync.Once
	lifecycleToken chan struct{}
	mu             sync.RWMutex
	state          State
	service        messaging.Service
	swuSession     *swu.Session
	observers      []Observer
	notifier       func(string)
	smsNotifier    func(dev, sender, content string, ts time.Time)
	stopped        bool
	obs            map[string]any
}

type swuStartConnector func(context.Context, *swu.Config, *zap.Logger) (*swu.Session, error)

var connectSWUForStart swuStartConnector = connectSWUUDP

type imsServiceFactory func(StartRequest, *identity.PreparedSession, *swu.Config, *swu.Session) (messaging.Service, error)

var newIMSServiceForStart imsServiceFactory = defaultIMSServiceForStart

type sipTransportFactory func(StartRequest, *identity.PreparedSession, *swu.Config, *swu.Session, imscore.SIPMessageConfig) (imscore.SIPTransport, error)

var newSIPTransportForStart sipTransportFactory = defaultSIPTransportForStart

func defaultIMSServiceForStart(req StartRequest, prepared *identity.PreparedSession, swuCfg *swu.Config, session *swu.Session) (messaging.Service, error) {
	imsi := strings.TrimSpace(req.Profile.IMSI)
	sipCfg := imscore.SIPMessageConfig{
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
		sipCfg.UserAgent = imscore.ResolveUserAgentForModel(prepared.EffectiveCarrier.DeviceModel)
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
		sipCfg.LocalPort = imscore.GenerateRandomSIPPort()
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
	registerRoute := imscore.DefaultRegisterRoute(sipCfg.RemoteAddr, sipCfg.Transport)
	if strings.EqualFold(strings.TrimSpace(sipCfg.RegisterRouteMode), "omit") {
		registerRoute = ""
	}
	logger.Info("IMS Core 正在启动",
		zap.String("trace_id", req.TraceID),
		zap.String("device_id", req.DeviceID),
		zap.String("addr", imsCoreAddrForLog(sipCfg.LocalHost, sipCfg.LocalPort)),
		zap.String("remote", sipCfg.RemoteAddr),
		zap.String("transport", sipCfg.Transport),
		zap.String("user_agent", firstNonEmpty(sipCfg.UserAgent, imscore.ResolveUserAgentForModel(sipCfg.DeviceModel))),
		zap.String("route", registerRoute),
		zap.String("preset_id", imsPresetIDForLog(prepared)),
		zap.String("register_template", imsRegisterTemplateForLog(prepared)),
		zap.String("register_policy", firstNonEmpty(sipCfg.RegisterPolicy.ID, "default")),
		zap.String("register_policy_source", registerPolicySourceForLog(sipCfg)),
		zap.Bool("strict_security_server_offer", sipCfg.StrictSecurityServerOffer != nil && *sipCfg.StrictSecurityServerOffer),
		zap.Strings("registrar_candidates", sipCfg.RegistrarCandidates),
	)
	ipsecInstaller, ok := sipTx.(imscore.IPSec3GPPInstaller)
	if !ok {
		return nil, errors.New("IMS SIP transport does not implement IPsec3GPP installation")
	}
	return imscore.NewService(imscore.Config{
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

func applyDefaultIMSRegisterProfile(cfg *imscore.SIPMessageConfig, imsi string) {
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
	if imei := imscore.GenerateStableIMEI(imsi, cfg.IMEI, cfg.DeviceModel); imei != "" {
		cfg.IMEI = imei
	}
}

func applyIMSRegisterTemplate(cfg *imscore.SIPMessageConfig, tpl carrier.IMSRegisterTemplate) {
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
	cfg.RegisterPolicy = imscore.RegisterPolicy{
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

func defaultSIPTransportForStart(req StartRequest, _ *identity.PreparedSession, _ *swu.Config, session *swu.Session, sipCfg imscore.SIPMessageConfig) (imscore.SIPTransport, error) {
	return imscore.NewSIPNetworkTransport(sipNetworkTransportConfigForStart(req, session, sipCfg))
}

func sipNetworkTransportConfigForStart(req StartRequest, session *swu.Session, sipCfg imscore.SIPMessageConfig) imscore.SIPNetworkTransportConfig {
	cfg := imscore.SIPNetworkTransportConfig{
		UserAgent:           firstNonEmpty(sipCfg.UserAgent, imscore.ResolveUserAgentForModel(sipCfg.DeviceModel)),
		LocalHost:           sipCfg.LocalHost,
		LocalPort:           sipCfg.LocalPort,
		RemoteAddr:          firstNonEmpty(sipCfg.RemoteAddr, firstRegistrarForStart(session)),
		RegistrarCandidates: append([]string(nil), sipCfg.RegistrarCandidates...),
		RegistrarDomain:     sipCfg.Domain,
		Timeout:             30 * time.Second,
		Diagnostics: imscore.SIPDiagnosticConfig{
			Mode:         imscore.SIPDiagnosticMode(req.SIPDiagnostics.Mode),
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

func applyRegistrarCandidatesFromTransport(cfg *imscore.SIPMessageConfig, transport imscore.SIPTransport) {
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

func securityMechanismsForStart(in []carrier.IPSec3GPPSecurityMechanism) []imscore.SecurityMechanism {
	if len(in) == 0 {
		return nil
	}
	out := make([]imscore.SecurityMechanism, 0, len(in))
	for _, mech := range in {
		out = append(out, imscore.SecurityMechanism{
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

func registerPolicySourceForLog(cfg imscore.SIPMessageConfig) string {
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

func imsSIPNetworkForStart(session *swu.Session, preferredStack string) (string, []string) {
	if session == nil {
		return "", nil
	}
	return selectIMSSIPNetwork(session.CPConfig(), preferredStack)
}

func selectIMSSIPNetwork(cp ikev2.CPConfig, preferredStack string) (string, []string) {
	registrarsByFamily := map[int][]string{4: {}, 6: {}}
	seen := make(map[string]struct{})
	for _, attr := range cp.Raw {
		var ip net.IP
		family := 0
		switch attr.Type {
		case 20:
			if len(attr.Value) >= net.IPv4len {
				ip = net.IP(attr.Value[:net.IPv4len])
				family = 4
			}
		case 21:
			if len(attr.Value) >= net.IPv6len {
				ip = net.IP(attr.Value[:net.IPv6len])
				family = 6
			}
		}
		if family == 0 || ip == nil || ip.IsUnspecified() {
			continue
		}
		addr := net.JoinHostPort(ip.String(), "5060")
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		registrarsByFamily[family] = append(registrarsByFamily[family], addr)
	}
	localByFamily := map[int][]net.IP{4: cp.IPv4Addrs, 6: cp.IPv6Addrs}
	families := []int{4, 6}
	if strings.EqualFold(strings.TrimSpace(preferredStack), "ipv6") {
		families = []int{6, 4}
	}
	localForFamily := func(family int) string {
		for _, ip := range localByFamily[family] {
			if family == 4 {
				if ip4 := ip.To4(); ip4 != nil {
					return ip4.String()
				}
				continue
			}
			if ip.To4() == nil && ip.To16() != nil {
				return ip.String()
			}
		}
		return ""
	}
	for _, family := range families {
		if len(registrarsByFamily[family]) == 0 {
			continue
		}
		if local := localForFamily(family); local != "" {
			return local, registrarsByFamily[family]
		}
	}
	for _, family := range families {
		if local := localForFamily(family); local != "" {
			return local, nil
		}
	}
	return "", nil
}

func firstRegistrarForStart(session *swu.Session) string {
	_, registrars := imsSIPNetworkForStart(session, "")
	if len(registrars) == 0 {
		return ""
	}
	return registrars[0]
}

func connectSWUUDP(ctx context.Context, cfg *swu.Config, logger *zap.Logger) (*swu.Session, error) {
	session := swu.NewSession(cfg, logger)
	if err := session.ConnectUDP(ctx); err != nil {
		_ = session.Close()
		return nil, err
	}
	return session, nil
}

func buildSWUConfig(req StartRequest) (*swu.Config, error) {
	prepared := req.Prepared
	if prepared == nil {
		p, err := identity.PrepareStart(identity.PrepareStartInput{
			DeviceID: req.DeviceID,
			Profile:  req.Profile,
			Access:   req.Access,
		})
		if err != nil {
			return nil, err
		}
		prepared = &p
	}
	profile := prepared.Profile
	if strings.TrimSpace(profile.IMSI) == "" {
		profile = req.Profile
	}
	remoteAddr := normalizeEPDGUDPAddr(prepared.EPDGAddr)
	if remoteAddr == "" {
		return nil, errors.New("SWu ePDG address unavailable")
	}
	var akaProvider swusim.AKAProvider
	if req.SIM != nil {
		akaProvider = req.SIM.runtimeSIMAdapter()
	}
	if akaProvider == nil {
		return nil, errors.New("SWu AKA provider unavailable")
	}
	carrierCfg := prepared.EffectiveCarrier
	ikeProposals := append([]string(nil), carrierCfg.IKEProposals...)
	if len(ikeProposals) == 0 {
		// No carrier preset: use the engine's 4-proposal default (offers DH group 2
		// so carriers like Telekom that mandate modp1024 can match). Mirrors the
		// binary's engine_swu.buildIKEProposals empty-branch.
		ikeProposals = append([]string(nil), swu.DefaultIKEProposals...)
	}
	espProposals := append([]string(nil), carrierCfg.ESPProposals...)
	if len(espProposals) == 0 {
		espProposals = append([]string(nil), swu.DefaultESPProposals...)
	}
	var onSessionDown func()
	if reconnectHandler := req.ReconnectHandler; reconnectHandler != nil {
		onSessionDown = func() {
			reconnectHandler("swu_session_down")
		}
	}
	transport := ipsec.TransportConfig{Mode: ipsec.TransportModeDirect}
	if req.Proxy != nil {
		if !req.Proxy.Enabled {
			return nil, fmt.Errorf("selected upstream proxy %q is disabled", strings.TrimSpace(req.Proxy.ID))
		}
		proxyAddr := strings.TrimSpace(req.Proxy.Addr)
		if proxyAddr == "" {
			return nil, fmt.Errorf("selected upstream proxy %q has no address", strings.TrimSpace(req.Proxy.ID))
		}
		dnsServers, err := proxytransport.DNSServerStrings(req.Proxy.DNSServers)
		if err != nil {
			return nil, fmt.Errorf("selected upstream proxy %q DNS configuration: %w", strings.TrimSpace(req.Proxy.ID), err)
		}
		transport = ipsec.TransportConfig{
			Mode: ipsec.TransportModeSOCKS5,
			SOCKS5: &ipsec.Socks5Config{
				ID:         strings.TrimSpace(req.Proxy.ID),
				Addr:       proxyAddr,
				Username:   req.Proxy.Username,
				Password:   req.Proxy.Password,
				DNSServers: dnsServers,
			},
		}
	}
	return &swu.Config{
		SessionID:             req.TraceID,
		DeviceID:              req.DeviceID,
		LocalAddr:             "0.0.0.0:0",
		RemoteAddr:            remoteAddr,
		Transport:             transport,
		IMSI:                  profile.IMSI,
		MCC:                   profile.MCC,
		MNC:                   profile.MNC,
		APN:                   firstNonEmpty(carrierCfg.APN, "ims"),
		IKEProposals:          ikeProposals,
		ESPProposals:          espProposals,
		IPStack:               carrierCfg.IPStack,
		AKAChallengeMode:      carrierCfg.AKAChallengeMode,
		AllowEncryption:       true,
		AKAProvider:           akaProvider,
		DPDIntervalSeconds:    carrierCfg.DPDIntervalSeconds,
		NATKeepaliveSeconds:   carrierCfg.NATKeepaliveSeconds,
		ReauthIntervalSeconds: carrierCfg.ReauthIntervalSeconds,
		OnSessionDown:         onSessionDown,
	}, nil
}

func normalizeEPDGUDPAddr(epdg string) string {
	epdg = strings.TrimSpace(epdg)
	if epdg == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(epdg); err == nil && strings.TrimSpace(host) != "" && strings.TrimSpace(port) != "" {
		return net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	if ip := net.ParseIP(strings.Trim(epdg, "[]")); ip != nil {
		return net.JoinHostPort(ip.String(), "500")
	}
	if strings.Contains(epdg, ":") && strings.Count(epdg, ":") > 1 {
		return net.JoinHostPort(strings.Trim(epdg, "[]"), "500")
	}
	return net.JoinHostPort(epdg, "500")
}

func createAndStartIMSService(ctx context.Context, req StartRequest, prepared *identity.PreparedSession, swuCfg *swu.Config, session *swu.Session) (messaging.Service, error) {
	if newIMSServiceForStart == nil {
		return nil, errors.New("IMS service factory unavailable")
	}
	service, err := newIMSServiceForStart(req, prepared, swuCfg, session)
	if err != nil {
		return nil, err
	}
	if starter, ok := service.(interface{ Start(context.Context) error }); ok {
		if err := starter.Start(context.WithoutCancel(ctx)); err != nil {
			_ = closeIMSService(context.Background(), service)
			return nil, err
		}
	}
	return service, nil
}

func (i *Instance) lockLifecycle(ctx context.Context) error {
	if i == nil {
		return errors.New("runtime instance unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	i.lifecycleOnce.Do(func() {
		i.lifecycleToken = make(chan struct{}, 1)
		i.lifecycleToken <- struct{}{}
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-i.lifecycleToken:
		return nil
	}
}

func (i *Instance) unlockLifecycle() {
	i.lifecycleToken <- struct{}{}
}

func Start(ctx context.Context, req StartRequest) (*Instance, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now()
	state := State{
		DeviceID:      req.DeviceID,
		Phase:         PhaseSIMReady,
		DataplaneMode: DataplaneModeUserspace,
		SIMReady:      req.SIM != nil,
		AccessReady:   req.Access != nil,
		NetworkMode:   req.NetworkMode,
		LastReason:    "sim_ready",
		UpdatedAt:     now,
	}
	inst := &Instance{
		state: state,
		obs: map[string]any{
			"phase":          string(state.Phase),
			"dataplane_mode": state.DataplaneMode,
			"status":         "not_implemented",
		},
	}
	// Contract §2.8 note1: poll ShouldRun (and ctx) between every phase and
	// abort — still returning a non-nil Instance the host can Stop — the moment
	// either goes false.
	proceed := func() bool {
		if req.ShouldRun != nil && !req.ShouldRun() {
			inst.setError("aborted", "runtime start aborted", "should_run=false")
			return false
		}
		if err := ctx.Err(); err != nil {
			inst.setError("context", err.Error(), "context canceled")
			return false
		}
		return true
	}
	if !proceed() {
		return inst, context.Canceled
	}
	if req.BeforeStart != nil {
		cfg := SessionConfig{
			DeviceID:    req.DeviceID,
			TraceID:     req.TraceID,
			NetworkMode: req.NetworkMode,
			Proxy:       req.Proxy,
		}
		if err := req.BeforeStart(ctx, cfg); err != nil {
			inst.setError("before_start", err.Error(), "before_start_failed")
			return inst, err
		}
	}
	if !proceed() {
		return inst, context.Canceled
	}
	prepared := req.Prepared
	if prepared == nil {
		p, err := identity.PrepareStart(identity.PrepareStartInput{
			DeviceID: req.DeviceID,
			Profile:  req.Profile,
			Access:   req.Access,
		})
		if err != nil {
			inst.setError("identity_prepare", err.Error(), "identity_prepare_failed")
			return inst, err
		}
		prepared = &p
		req.Prepared = prepared
	}
	serviceReq := req
	serviceReq.Dispatch = runtimeStateDispatcher{inst: inst, next: req.Dispatch}
	swuCfg, err := buildSWUConfig(req)
	if err != nil {
		inst.setError("swu_config", err.Error(), "swu_config_failed")
		return inst, err
	}
	if !proceed() {
		return inst, context.Canceled
	}
	var session *swu.Session
	swuCfg.OnInnerNetworkChange = func(changeCtx context.Context, change swu.InnerNetworkChange) error {
		return inst.rebindIMSAfterSWuNetworkChange(changeCtx, serviceReq, prepared, swuCfg, session, change)
	}
	session, err = connectSWUForStart(ctx, swuCfg, currentLogger())
	if err != nil {
		errorClass := "swu_connect"
		reason := "swu_connect_failed"
		if stage := ipsec.TransportErrorStage(err); stage != "" {
			errorClass = stage
			reason = stage
		}
		inst.setError(errorClass, err.Error(), reason)
		return inst, err
	}
	// Re-check before declaring tunnel-ready: ShouldRun may have flipped during
	// the (potentially long) SWu bring-up. Tear down the freshly-built session
	// rather than publishing a ready state we were asked not to reach.
	if req.ShouldRun != nil && !req.ShouldRun() {
		_ = session.Close()
		inst.setError("aborted", "runtime start aborted", "should_run=false")
		return inst, context.Canceled
	}
	service, serviceErr := createAndStartIMSService(ctx, serviceReq, prepared, swuCfg, session)
	if serviceErr != nil {
		_ = session.Close()
		inst.setError("imscore", serviceErr.Error(), "imscore_create_failed")
		return inst, serviceErr
	}
	inst.mu.Lock()
	inst.swuSession = session
	inst.service = service
	inst.state.TunnelReady = true
	inst.state.Phase = PhaseReady
	inst.state.LastErrorClass = ""
	inst.state.LastError = ""
	inst.state.LastReason = "tunnel_ready"
	inst.state.UpdatedAt = time.Now()
	if inst.obs == nil {
		inst.obs = make(map[string]any)
	}
	inst.obs["status"] = inst.state.LastReason
	inst.obs["phase"] = string(PhaseReady)
	inst.obs["tunnel_ready"] = true
	inst.obs["ims_ready"] = inst.state.IMSReady
	inst.obs["sms_ready"] = inst.state.SMSReady
	inst.obs["sms_service"] = inst.service != nil
	inst.obs["epdg"] = swuCfg.RemoteAddr
	transportMode := swuCfg.Transport.Mode
	if transportMode == "" {
		transportMode = ipsec.TransportModeDirect
	}
	inst.obs["outer_transport"] = string(transportMode)
	if proxy := swuCfg.Transport.SOCKS5; proxy != nil {
		inst.obs["upstream_proxy_id"] = proxy.ID
		inst.obs["upstream_proxy_addr"] = proxy.Addr
		inst.obs["upstream_proxy_dns"] = append([]string(nil), proxy.DNSServers...)
	}
	inst.mu.Unlock()
	inst.publish(ctx, "state")
	if req.Dispatch != nil {
		data := map[string]any{
			"epdg":            swuCfg.RemoteAddr,
			"dataplane_mode":  DataplaneModeUserspace,
			"outer_transport": string(transportMode),
		}
		if proxy := swuCfg.Transport.SOCKS5; proxy != nil {
			data["upstream_proxy_id"] = proxy.ID
		}
		req.Dispatch.Dispatch(ctx, eventhost.Generic{
			DevID: req.DeviceID,
			Kind:  "runtime_tunnel_ready",
			Data:  data,
		})
	}
	return inst, nil
}

func (i *Instance) rebindIMSAfterSWuNetworkChange(ctx context.Context, req StartRequest, prepared *identity.PreparedSession, swuCfg *swu.Config, session *swu.Session, change swu.InnerNetworkChange) error {
	if i == nil || session == nil {
		return errors.New("runtime IMS rebind session unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := i.lockLifecycle(ctx); err != nil {
		return err
	}
	publishState := false
	defer func() {
		i.unlockLifecycle()
		if publishState {
			i.publish(context.Background(), "state")
		}
	}()

	i.mu.Lock()
	if i.stopped || i.swuSession != session {
		i.mu.Unlock()
		return context.Canceled
	}
	oldService := i.service
	i.service = nil
	i.state.IMSReady = false
	i.state.SMSReady = false
	i.state.LastReason = "swu_inner_network_rebind"
	i.state.UpdatedAt = time.Now()
	if i.obs == nil {
		i.obs = make(map[string]any)
	}
	i.obs["ims_ready"] = false
	i.obs["sms_ready"] = false
	i.obs["sms_service"] = false
	i.obs["status"] = i.state.LastReason
	i.mu.Unlock()
	publishState = true

	logger := currentLogger()
	logger.Info("SWu 重认证内层网络变化，正在重建 IMS",
		zap.String("trace_id", req.TraceID),
		zap.String("device_id", req.DeviceID),
		zap.String("old_ipv4", fmt.Sprint(change.Previous.IPv4Addrs)),
		zap.String("new_ipv4", fmt.Sprint(change.Current.IPv4Addrs)),
		zap.String("old_ipv6", fmt.Sprint(change.Previous.IPv6Addrs)),
		zap.String("new_ipv6", fmt.Sprint(change.Current.IPv6Addrs)),
	)
	if err := closeIMSServiceForNetworkChange(ctx, oldService); err != nil {
		return fmt.Errorf("close IMS service for SWu network change: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	i.mu.RLock()
	aborted := i.stopped || i.swuSession != session
	i.mu.RUnlock()
	if aborted {
		return context.Canceled
	}

	newService, err := createAndStartIMSService(ctx, req, prepared, swuCfg, session)
	if err != nil {
		return fmt.Errorf("start IMS service after SWu network change: %w", err)
	}

	i.mu.Lock()
	if i.stopped || i.swuSession != session {
		i.mu.Unlock()
		_ = closeIMSServiceForNetworkChange(context.Background(), newService)
		return context.Canceled
	}
	i.service = newService
	if i.obs == nil {
		i.obs = make(map[string]any)
	}
	i.obs["sms_service"] = true
	i.mu.Unlock()
	logger.Info("IMS 已基于重认证后的内层网络重新启动，等待 REGISTER",
		zap.String("trace_id", req.TraceID),
		zap.String("device_id", req.DeviceID),
	)
	return nil
}

func (i *Instance) State() State {
	if i == nil {
		return State{}
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.state
}

func (i *Instance) RuntimeState() State {
	return i.State()
}

func (i *Instance) Status() string {
	if i == nil {
		return "VoWiFi: STOPPED"
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	if i.stopped {
		return "VoWiFi: STOPPED"
	}
	if i.state.LastReason != "" {
		return i.state.LastReason
	}
	if i.state.Phase != "" {
		return string(i.state.Phase)
	}
	return "VoWiFi: INIT"
}

func (i *Instance) Obs() map[string]interface{} {
	if i == nil {
		return nil
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make(map[string]interface{}, len(i.obs)+3)
	for k, v := range i.obs {
		out[k] = v
	}
	out["status"] = i.Status()
	out["phase"] = string(i.state.Phase)
	out["dataplane_mode"] = i.state.DataplaneMode
	return out
}

func (i *Instance) Service() Service {
	if i == nil {
		return nil
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.service
}

func (i *Instance) AddObserver(o Observer) {
	if i == nil || o == nil {
		return
	}
	i.mu.Lock()
	i.observers = append(i.observers, o)
	state := i.state
	i.mu.Unlock()
	if !state.UpdatedAt.IsZero() || state.Phase != "" || state.DeviceID != "" {
		o.OnRuntimeHostEvent(context.Background(), Event{Type: "state", State: state, Time: time.Now()})
	}
}

func (i *Instance) SetNotifier(n func(string)) {
	if i == nil {
		return
	}
	i.mu.Lock()
	i.notifier = n
	i.mu.Unlock()
}

func (i *Instance) SetSMSNotifier(n func(dev, sender, content string, ts time.Time)) {
	if i == nil {
		return
	}
	i.mu.Lock()
	i.smsNotifier = n
	i.mu.Unlock()
}

func (i *Instance) Stop(ctx context.Context) error {
	if i == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	i.mu.Lock()
	if i.stopped {
		i.mu.Unlock()
		return nil
	}
	i.stopped = true
	session := i.swuSession
	service := i.service
	i.swuSession = nil
	i.service = nil
	i.state.Phase = PhaseStopped
	i.state.TunnelReady = false
	i.state.IMSReady = false
	i.state.SMSReady = false
	i.state.UpdatedAt = time.Now()
	i.state.LastReason = "stopped"
	i.mu.Unlock()
	i.publish(context.Background(), "state")

	serviceErr := closeIMSService(ctx, service)
	if session != nil {
		// §2.8 note4: Stop must honour ctx (the host uses a ~10s timeout), so
		// bound session teardown and let it finish in the background on timeout.
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = session.Close()
		}()
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
	// A rebind owns any IMS service it detached before Stop claimed the
	// Instance. Join that transaction after the live service and SWu session
	// have been revoked, so a timeout cannot leave a usable old tunnel behind.
	lifecycleErr := i.lockLifecycle(ctx)
	if lifecycleErr == nil {
		i.unlockLifecycle()
	}
	return errors.Join(serviceErr, lifecycleErr)
}

func (i *Instance) StopShared(ctx context.Context) error {
	return i.Stop(ctx)
}

func (i *Instance) TriggerMOBIKE(oldIP, newIP string) error {
	if i == nil {
		return ErrNotImplemented
	}
	i.mu.Lock()
	if i.obs == nil {
		i.obs = make(map[string]any)
	}
	i.obs["mobike_old_ip"] = oldIP
	i.obs["mobike_new_ip"] = newIP
	session := i.swuSession
	i.mu.Unlock()
	if session != nil {
		return session.UpdateAddresses(oldIP, newIP)
	}
	return ErrNotImplemented
}

func (i *Instance) SendSMSWithResult(ctx context.Context, to, text string) (messaging.SendOutcome, error) {
	return i.SendSMSWithOptions(ctx, to, text, messaging.SendOptions{})
}

func (i *Instance) SendSMSWithOptions(ctx context.Context, to, text string, opts messaging.SendOptions) (messaging.SendOutcome, error) {
	svc := i.Service()
	if svc == nil {
		return messaging.SendOutcome{}, ErrNotImplemented
	}
	return svc.SendSMSWithOptions(ctx, to, text, opts)
}

func (i *Instance) GetSMSDeliveryStatus(messageID string) (*messaging.DeliveryStatus, error) {
	svc := i.Service()
	if svc == nil {
		return nil, ErrNotImplemented
	}
	return svc.GetSMSDeliveryStatus(messageID)
}

func (i *Instance) setError(class, message, reason string) {
	if i == nil {
		return
	}
	i.mu.Lock()
	i.state.LastErrorClass = class
	i.state.LastError = message
	i.state.LastReason = reason
	i.state.UpdatedAt = time.Now()
	if i.obs == nil {
		i.obs = make(map[string]any)
	}
	i.obs["last_error_class"] = class
	i.obs["last_error"] = message
	i.obs["last_reason"] = reason
	i.mu.Unlock()
	i.publish(context.Background(), "state")
}

func (i *Instance) publish(ctx context.Context, typ string) {
	i.mu.RLock()
	observers := append([]Observer(nil), i.observers...)
	state := i.state
	i.mu.RUnlock()
	if len(observers) == 0 {
		return
	}
	ev := Event{Type: typ, State: state, Time: time.Now()}
	for _, o := range observers {
		if o != nil {
			o.OnRuntimeHostEvent(ctx, ev)
		}
	}
}

type runtimeStateDispatcher struct {
	inst *Instance
	next eventhost.Dispatcher
}

func (d runtimeStateDispatcher) Dispatch(ctx context.Context, e eventhost.Event) {
	if d.inst != nil && e != nil {
		d.inst.applyIMSRuntimeEvent(ctx, e)
	}
	if d.next != nil {
		d.next.Dispatch(ctx, e)
	}
}

func (i *Instance) applyIMSRuntimeEvent(ctx context.Context, e eventhost.Event) {
	if i == nil || e == nil {
		return
	}
	now := time.Now()
	var changed bool
	i.mu.Lock()
	if i.obs == nil {
		i.obs = make(map[string]any)
	}
	switch e.Type() {
	case eventhost.EventTypeIMSRegistered:
		if !i.state.IMSReady || i.state.LastReason != eventhost.EventTypeIMSRegistered {
			i.state.IMSReady = true
			i.state.LastReason = eventhost.EventTypeIMSRegistered
			i.state.UpdatedAt = now
			i.obs["ims_ready"] = true
			i.obs["status"] = i.state.LastReason
			changed = true
		}
	case eventhost.EventTypeSMSReady:
		if !i.state.SMSReady || i.state.LastReason != eventhost.EventTypeSMSReady {
			i.state.SMSReady = true
			i.state.LastReason = eventhost.EventTypeSMSReady
			i.state.UpdatedAt = now
			i.obs["sms_ready"] = true
			i.obs["status"] = i.state.LastReason
			changed = true
		}
	case eventhost.EventTypeIMSRecoveryNeeded:
		reason := eventhost.EventTypeIMSRecoveryNeeded
		if recovery, ok := e.(eventhost.IMSRecoveryNeeded); ok && strings.TrimSpace(recovery.Reason) != "" {
			reason = recovery.Reason
		}
		if i.state.IMSReady || i.state.SMSReady || i.state.LastReason != reason {
			i.state.IMSReady = false
			i.state.SMSReady = false
			i.state.LastReason = reason
			i.state.UpdatedAt = now
			i.obs["ims_ready"] = false
			i.obs["sms_ready"] = false
			i.obs["status"] = reason
			changed = true
		}
	}
	i.mu.Unlock()
	if changed {
		i.publish(ctx, "state")
	}
}

func closeIMSService(ctx context.Context, service messaging.Service) error {
	if closer, ok := service.(interface{ CloseContext(context.Context) error }); ok {
		return closer.CloseContext(ctx)
	}
	if closer, ok := service.(interface{ Close() error }); ok {
		return closer.Close()
	}
	return nil
}

func closeIMSServiceForNetworkChange(ctx context.Context, service messaging.Service) error {
	if closer, ok := service.(interface {
		CloseForNetworkChange(context.Context) error
	}); ok {
		return closer.CloseForNetworkChange(ctx)
	}
	return closeIMSService(ctx, service)
}
