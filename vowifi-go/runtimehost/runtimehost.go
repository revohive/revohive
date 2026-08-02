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

	swusim "github.com/iniwex5/vowifi-go/engine/sim"
	"github.com/iniwex5/vowifi-go/engine/swu"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/identity"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/runtimehost/voicehost"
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

type DataplanePolicy struct {
	Mode string
}

type ProxyConfig struct {
	ID       string
	Addr     string
	Username string
	Password string
	Enabled  bool
}

type SessionConfig struct {
	DeviceID      string
	TraceID       string
	DataplaneMode string
	NetworkMode   string
	Proxy         *ProxyConfig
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
	Mode          StartMode
	DeviceID      string
	TraceID       string
	Profile       identity.Profile
	Prepared      *identity.PreparedSession
	NetworkMode   string
	VoiceGateway  *voicehost.Gateway
	SIM           SIMAdapter
	Access        ModemAccess
	Dataplane     DataplanePolicy
	Proxy         *ProxyConfig
	DeliveryStore messaging.DeliveryStore
	Dispatch      eventhost.Dispatcher
	BeforeStart   func(context.Context, SessionConfig) error
	ShouldRun     func() bool
}

type Instance struct {
	mu          sync.RWMutex
	state       State
	service     messaging.Service
	swuSession  *swu.Session
	observers   []Observer
	notifier    func(string)
	smsNotifier func(dev, sender, content string, ts time.Time)
	stopped     bool
	obs         map[string]any
}

type swuStartConnector func(context.Context, *swu.Config, *zap.Logger) (*swu.Session, error)

var connectSWUForStart swuStartConnector = connectSWUUDP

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
		ikeProposals = []string{"aes256-sha256-prfsha256-modp2048"}
	}
	espProposals := append([]string(nil), carrierCfg.ESPProposals...)
	if len(espProposals) == 0 {
		espProposals = []string{"aes256-sha256-prfsha256-modp2048"}
	}
	return &swu.Config{
		SessionID:             req.TraceID,
		DeviceID:              req.DeviceID,
		LocalAddr:             "0.0.0.0:0",
		RemoteAddr:            remoteAddr,
		IMSI:                  profile.IMSI,
		MCC:                   profile.MCC,
		MNC:                   profile.MNC,
		IKEProposals:          ikeProposals,
		ESPProposals:          espProposals,
		IPStack:               carrierCfg.IPStack,
		AllowEncryption:       true,
		AKAProvider:           akaProvider,
		DataplaneMode:         req.Dataplane.Mode,
		DPDIntervalSeconds:    carrierCfg.DPDIntervalSeconds,
		NATKeepaliveSeconds:   carrierCfg.NATKeepaliveSeconds,
		ReauthIntervalSeconds: carrierCfg.ReauthIntervalSeconds,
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

func Start(ctx context.Context, req StartRequest) (*Instance, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now()
	dataplaneMode := req.Dataplane.Mode
	state := State{
		DeviceID:      req.DeviceID,
		Phase:         PhaseSIMReady,
		DataplaneMode: dataplaneMode,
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
			DeviceID:      req.DeviceID,
			TraceID:       req.TraceID,
			DataplaneMode: dataplaneMode,
			NetworkMode:   req.NetworkMode,
			Proxy:         req.Proxy,
		}
		if err := req.BeforeStart(ctx, cfg); err != nil {
			inst.setError("before_start", err.Error(), "before_start_failed")
			return inst, err
		}
	}
	if !proceed() {
		return inst, context.Canceled
	}
	swuCfg, err := buildSWUConfig(req)
	if err != nil {
		inst.setError("swu_config", err.Error(), "swu_config_failed")
		return inst, err
	}
	if !proceed() {
		return inst, context.Canceled
	}
	session, err := connectSWUForStart(ctx, swuCfg, currentLogger())
	if err != nil {
		inst.setError("swu_connect", err.Error(), "swu_connect_failed")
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
	inst.mu.Lock()
	inst.swuSession = session
	inst.state.TunnelReady = true
	inst.state.Phase = PhaseReady
	inst.state.LastErrorClass = ""
	inst.state.LastError = ""
	inst.state.LastReason = "tunnel_ready"
	inst.state.UpdatedAt = time.Now()
	if inst.obs == nil {
		inst.obs = make(map[string]any)
	}
	inst.obs["status"] = "tunnel_ready"
	inst.obs["phase"] = string(PhaseReady)
	inst.obs["tunnel_ready"] = true
	inst.obs["epdg"] = swuCfg.RemoteAddr
	inst.mu.Unlock()
	inst.publish(ctx, "state")
	if req.Dispatch != nil {
		req.Dispatch.Dispatch(ctx, eventhost.Generic{
			DevID: req.DeviceID,
			Kind:  "runtime_tunnel_ready",
			Data:  map[string]any{"epdg": swuCfg.RemoteAddr, "dataplane_mode": dataplaneMode},
		})
	}
	return inst, nil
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
	i.swuSession = nil
	i.state.Phase = PhaseStopped
	i.state.TunnelReady = false
	i.state.UpdatedAt = time.Now()
	i.state.LastReason = "stopped"
	i.mu.Unlock()
	if session != nil {
		// §2.8 note4: Stop must honour ctx (the host uses a ~10s timeout). SWu
		// teardown runs netlink/XFRM cleanup that can exceed that on a loaded
		// host, so bound it: run Close in a goroutine and give up once ctx
		// expires, letting the teardown finish in the background rather than
		// blocking Stop past its deadline.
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
	i.publish(context.Background(), "state")
	return nil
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

func (i *Instance) SendUSSD(ctx context.Context, cmd string) (*messaging.USSDResult, error) {
	svc := i.Service()
	if svc == nil {
		return nil, ErrNotImplemented
	}
	return svc.SendUSSD(ctx, cmd)
}

func (i *Instance) ContinueUSSD(ctx context.Context, sessionID, input string) (*messaging.USSDResult, error) {
	svc := i.Service()
	if svc == nil {
		return nil, ErrNotImplemented
	}
	return svc.ContinueUSSD(ctx, sessionID, input)
}

func (i *Instance) CancelUSSD(ctx context.Context, sessionID string) error {
	svc := i.Service()
	if svc == nil {
		return ErrNotImplemented
	}
	return svc.CancelUSSD(ctx, sessionID)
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
