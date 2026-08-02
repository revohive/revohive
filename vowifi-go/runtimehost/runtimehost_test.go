package runtimehost

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/engine/ikev2"
	"github.com/iniwex5/vowifi-go/engine/sim"
	"github.com/iniwex5/vowifi-go/engine/swu"
	"github.com/iniwex5/vowifi-go/internal/vowifi/imscore"
	"github.com/iniwex5/vowifi-go/internal/vowifi/ipsec3gpp"
	"github.com/iniwex5/vowifi-go/runtimehost/carrier"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/identity"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"go.uber.org/zap"
)

type runtimeHostTestAKAProvider struct{}

func (runtimeHostTestAKAProvider) CalculateAKA(rand, autn []byte) (sim.AKAResult, error) {
	return sim.AKAResult{}, nil
}

type runtimeHostSIPTransportStub struct{}

func (runtimeHostSIPTransportStub) Do(context.Context, *sip.Request) (*sip.Response, error) {
	return nil, errors.New("unused test SIP transport")
}

type runtimeHostRegistrarTransportStub struct {
	runtimeHostSIPTransportStub
	candidates []string
}

func (s runtimeHostRegistrarTransportStub) RegistrarCandidates() []string {
	return append([]string(nil), s.candidates...)
}

func (runtimeHostSIPTransportStub) InstallIPSec3GPP(context.Context, ipsec3gpp.Policy) (func() error, error) {
	return func() error { return nil }, nil
}

func TestStartConnectsSWUAndMarksTunnelReady(t *testing.T) {
	oldConnector := connectSWUForStart
	oldFactory := newIMSServiceForStart
	t.Cleanup(func() {
		connectSWUForStart = oldConnector
		newIMSServiceForStart = oldFactory
	})

	var gotCfg *swu.Config
	connectSWUForStart = func(ctx context.Context, cfg *swu.Config, logger *zap.Logger) (*swu.Session, error) {
		gotCfg = cfg
		return swu.NewSession(cfg, logger), nil
	}
	started := make(chan struct{})
	release := make(chan struct{})
	newIMSServiceForStart = func(req StartRequest, _ *identity.PreparedSession, _ *swu.Config, _ *swu.Session) (messaging.Service, error) {
		return &runtimeHostIMSReadyTestService{dispatch: req.Dispatch, started: started, release: release}, nil
	}

	prepared := identity.PreparedSession{
		Profile: identity.Profile{IMSI: "001010123456789", MCC: "001", MNC: "01"},
		EffectiveCarrier: carrier.EffectiveCarrierConfig{
			IPStack:               "ipv4",
			AKAChallengeMode:      "recompute",
			IKEProposals:          []string{"aes128-sha1-prfsha1-modp1024"},
			ESPProposals:          []string{"aes256-sha256-prfsha256-modp2048"},
			DPDIntervalSeconds:    42,
			NATKeepaliveSeconds:   20,
			ReauthIntervalSeconds: 180,
		},
		EPDGAddr: "epdg.example.test",
	}
	inst, err := Start(context.Background(), StartRequest{
		DeviceID: "dev-1",
		TraceID:  "trace-1",
		Prepared: &prepared,
		SIM:      NewReaderSIMAdapter(runtimeHostTestAKAProvider{}),
		Dataplane: DataplanePolicy{
			Mode: "userspace",
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if gotCfg == nil {
		t.Fatal("SWu connector was not called")
	}
	if gotCfg.RemoteAddr != "epdg.example.test:500" {
		t.Fatalf("RemoteAddr = %q", gotCfg.RemoteAddr)
	}
	if gotCfg.IMSI != "001010123456789" || gotCfg.MCC != "001" || gotCfg.MNC != "01" {
		t.Fatalf("identity config = IMSI %q MCC %q MNC %q", gotCfg.IMSI, gotCfg.MCC, gotCfg.MNC)
	}
	if gotCfg.IPStack != "ipv4" || len(gotCfg.IKEProposals) != 1 || gotCfg.IKEProposals[0] != "aes128-sha1-prfsha1-modp1024" {
		t.Fatalf("carrier config not propagated: %#v", gotCfg)
	}
	if gotCfg.AKAChallengeMode != "recompute" {
		t.Fatalf("AKAChallengeMode = %q, want recompute", gotCfg.AKAChallengeMode)
	}
	if gotCfg.DPDIntervalSeconds != 42 || gotCfg.NATKeepaliveSeconds != 20 || gotCfg.ReauthIntervalSeconds != 180 {
		t.Fatalf("timer config not propagated: DPD=%d NAT=%d Reauth=%d", gotCfg.DPDIntervalSeconds, gotCfg.NATKeepaliveSeconds, gotCfg.ReauthIntervalSeconds)
	}
	if gotCfg.DataplaneMode != "userspace" {
		t.Fatalf("DataplaneMode = %q", gotCfg.DataplaneMode)
	}
	st := inst.State()
	if !st.TunnelReady || st.IMSReady || st.SMSReady || st.Phase != PhaseReady || st.LastReason != "tunnel_ready" {
		t.Fatalf("state = %+v, want tunnel ready with IMS/SMS pending registration", st)
	}
	if inst.Service() == nil {
		t.Fatal("Service() is nil")
	}
	if err := inst.TriggerMOBIKE("10.0.0.1", "10.0.0.2"); err != nil {
		t.Fatalf("TriggerMOBIKE: %v", err)
	}
	if err := inst.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if st := inst.State(); st.TunnelReady || st.Phase != PhaseStopped {
		t.Fatalf("stopped state = %+v", st)
	}
}

func TestBuildSWUConfigUsesBinaryDefaultsWithoutCarrierPreset(t *testing.T) {
	prepared := identity.PreparedSession{
		Profile:  identity.Profile{IMSI: "262022617582708", MCC: "262", MNC: "02"},
		EPDGAddr: "139.7.117.170:500",
	}
	cfg, err := buildSWUConfig(StartRequest{
		DeviceID: "dev-1",
		TraceID:  "trace-1",
		Prepared: &prepared,
		SIM:      NewReaderSIMAdapter(runtimeHostTestAKAProvider{}),
	})
	if err != nil {
		t.Fatalf("buildSWUConfig: %v", err)
	}
	if !reflect.DeepEqual(cfg.IKEProposals, swu.DefaultIKEProposals) {
		t.Fatalf("IKEProposals = %#v, want %#v", cfg.IKEProposals, swu.DefaultIKEProposals)
	}
	if !reflect.DeepEqual(cfg.ESPProposals, swu.DefaultESPProposals) {
		t.Fatalf("ESPProposals = %#v, want %#v", cfg.ESPProposals, swu.DefaultESPProposals)
	}
	if cfg.APN != "ims" {
		t.Fatalf("APN = %q, want ims", cfg.APN)
	}
}

func TestDefaultIMSServiceForStartPropagatesRegisterTemplate(t *testing.T) {
	oldFactory := newSIPTransportForStart
	t.Cleanup(func() { newSIPTransportForStart = oldFactory })

	var got imscore.SIPMessageConfig
	newSIPTransportForStart = func(_ StartRequest, _ *identity.PreparedSession, _ *swu.Config, _ *swu.Session, sipCfg imscore.SIPMessageConfig) (imscore.SIPTransport, error) {
		got = sipCfg
		return runtimeHostSIPTransportStub{}, nil
	}

	strictSecurityServerOffer := false
	prepared := identity.PreparedSession{
		Profile: identity.Profile{IMSI: "001010123456789", MCC: "001", MNC: "01", IMEI: "356938031234561"},
		IMSIdentity: identity.IMSIdentity{
			Domain: "ims.example",
			IMPI:   "001010123456789@ims.example",
			IMPU:   "sip:001010123456789@ims.example",
		},
		EffectiveCarrier: carrier.EffectiveCarrierConfig{
			DeviceModel: "iphone15,4",
			IMSRegisterTemplate: carrier.IMSRegisterTemplate{
				ID:                          "custom",
				SupportedHeader:             "path",
				AllowHeader:                 "REGISTER, MESSAGE",
				ICSIRef:                     "urn%3Acustom",
				SMSRoutingMethod:            "ip_sm_gw",
				SMSRoutingGW:                "sip:sms-gw.example.net",
				ContactAccessType:           "wlan1",
				ContactUserMode:             "uuid",
				ExpiresSeconds:              600000,
				RegisterRouteMode:           "omit",
				ContactParamOrder:           []string{"audio", "smsip"},
				IncludePANIAuthenticated:    true,
				SecAgreeMode:                "off",
				UsePlainDigestPlaceholder:   true,
				StrictSecurityServerOffer:   &strictSecurityServerOffer,
				EnableInitialRejectFallback: true,
				RegisterPolicy: carrier.IMSRegisterPolicy{
					ID:                               "custom-policy",
					TemporaryStatusCodes:             []int{480, 503},
					ForbiddenStatusCodes:             []int{403},
					InitialRejectFallbackStatusCodes: []int{400, 403},
					TemporaryRetrySeconds:            17,
				},
			},
		},
	}
	session := swu.NewSession(&swu.Config{}, zap.NewNop())
	_, err := defaultIMSServiceForStart(StartRequest{
		DeviceID: "dev-1",
		Prepared: &prepared,
	}, &prepared, &swu.Config{}, session)
	if err != nil {
		t.Fatalf("defaultIMSServiceForStart: %v", err)
	}

	if got.Domain != "ims.example" || got.PrivateIdentity != "001010123456789@ims.example" || got.PublicIdentity != "sip:001010123456789@ims.example" {
		t.Fatalf("IMS identity not propagated: %#v", got)
	}
	if !reflect.DeepEqual(got.ContactParamOrder, []string{"audio", "smsip"}) {
		t.Fatalf("ContactParamOrder = %#v", got.ContactParamOrder)
	}
	if got.SupportedHeader != "path" || got.AllowHeader != "REGISTER, MESSAGE" || got.ICSIRef != "urn%3Acustom" || got.SecAgreeMode != "off" {
		t.Fatalf("register template not propagated: %#v", got)
	}
	if got.SMSRoutingMethod != "ip_sm_gw" || got.SMSRoutingGW != "sip:sms-gw.example.net" {
		t.Fatalf("SMS routing policy not propagated: %#v", got)
	}
	if !got.UsePlainDigestPlaceholder {
		t.Fatalf("UsePlainDigestPlaceholder not propagated: %#v", got)
	}
	if got.StrictSecurityServerOffer == nil || *got.StrictSecurityServerOffer {
		t.Fatalf("StrictSecurityServerOffer = %v, want explicit false", got.StrictSecurityServerOffer)
	}
	if !got.EnableInitialRejectFallback || got.RegisterPolicy.ID != "custom-policy" ||
		!reflect.DeepEqual(got.RegisterPolicy.TemporaryStatusCodes, []int{480, 503}) ||
		!reflect.DeepEqual(got.RegisterPolicy.ForbiddenStatusCodes, []int{403}) ||
		!reflect.DeepEqual(got.RegisterPolicy.InitialRejectFallbackStatusCodes, []int{400, 403}) ||
		got.RegisterPolicy.TemporaryRetrySeconds != 17 {
		t.Fatalf("REGISTER failure policy not propagated: %#v", got)
	}
	if got.ContactAccessType != "wlan1" || got.ContactUserMode != "uuid" || got.ExpiresSeconds != 600000 || got.RegisterRouteMode != "omit" {
		t.Fatalf("Vodafone register shape not propagated: %#v", got)
	}
	if !got.IncludePANIAuthenticated {
		t.Fatalf("Vodafone register phase/security flags not propagated: %#v", got)
	}
	if got.LocalPort < 49152 || got.LocalPort > 65535 {
		t.Fatalf("initial SIP local port = %d", got.LocalPort)
	}
	if got.IMEI != "356938031234561" {
		t.Fatalf("profile IMEI = %q", got.IMEI)
	}
	if got.UserAgent != "iOS/18.2.1 iPhone (iPhone15,4)" {
		t.Fatalf("UserAgent = %q", got.UserAgent)
	}
}

func TestSelectIMSSIPNetworkHonorsFamilyAndKeepsCandidates(t *testing.T) {
	cp := ikev2.CPConfig{
		IPv4Addrs: []net.IP{net.ParseIP("10.0.0.10")},
		IPv6Addrs: []net.IP{net.ParseIP("2001:db8::10")},
		Raw: []ikev2.CPAttribute{
			{Type: 20, Value: net.ParseIP("198.51.100.20").To4()},
			{Type: 21, Value: net.ParseIP("2001:db8::20").To16()},
			{Type: 21, Value: net.ParseIP("2001:db8::30").To16()},
			{Type: 21, Value: net.ParseIP("2001:db8::20").To16()},
		},
	}
	local, registrars := selectIMSSIPNetwork(cp, "ipv6")
	if local != "2001:db8::10" || !reflect.DeepEqual(registrars, []string{"[2001:db8::20]:5060", "[2001:db8::30]:5060"}) {
		t.Fatalf("IPv6 selection local=%q registrars=%v", local, registrars)
	}
	local, registrars = selectIMSSIPNetwork(cp, "ipv4")
	if local != "10.0.0.10" || !reflect.DeepEqual(registrars, []string{"198.51.100.20:5060"}) {
		t.Fatalf("IPv4 selection local=%q registrars=%v", local, registrars)
	}
	cp.Raw = nil
	local, registrars = selectIMSSIPNetwork(cp, "ipv6")
	if local != "2001:db8::10" || len(registrars) != 0 {
		t.Fatalf("DNS fallback selection local=%q registrars=%v", local, registrars)
	}
}

func TestApplyRegistrarCandidatesFromTransportUsesDiscoveredSet(t *testing.T) {
	cfg := imscore.SIPMessageConfig{RemoteAddr: "198.51.100.10:5060"}
	want := []string{"198.51.100.20:5060", "198.51.100.30:5060"}
	applyRegistrarCandidatesFromTransport(&cfg, runtimeHostRegistrarTransportStub{candidates: want})
	if cfg.RemoteAddr != want[0] || !reflect.DeepEqual(cfg.RegistrarCandidates, want) {
		t.Fatalf("SIP registrar config=%+v want candidates %v", cfg, want)
	}
}

func TestDefaultIMSServiceForStartUsesUnpresetRegisterProfile(t *testing.T) {
	oldFactory := newSIPTransportForStart
	t.Cleanup(func() { newSIPTransportForStart = oldFactory })

	var got imscore.SIPMessageConfig
	newSIPTransportForStart = func(_ StartRequest, _ *identity.PreparedSession, _ *swu.Config, _ *swu.Session, sipCfg imscore.SIPMessageConfig) (imscore.SIPTransport, error) {
		got = sipCfg
		return runtimeHostSIPTransportStub{}, nil
	}

	prepared := identity.PreparedSession{
		Profile: identity.Profile{
			IMSI: "262022617582708",
			MCC:  "262",
			MNC:  "02",
			IMEI: "867435051081768",
		},
		IMSIdentity: identity.IMSIdentity{
			Domain: "ims.mnc002.mcc262.3gppnetwork.org",
			IMPI:   "262022617582708@ims.mnc002.mcc262.3gppnetwork.org",
			IMPU:   "sip:262022617582708@ims.mnc002.mcc262.3gppnetwork.org",
		},
		EffectiveCarrier: carrier.EffectiveCarrierConfig{
			IMSRegisterTemplate: carrier.IMSRegisterTemplate{
				SMSRoutingMethod: "ip_sm_gw",
				SMSRoutingGW:     "sip:sms-gw.example.net",
			},
		},
	}
	session := swu.NewSession(&swu.Config{}, zap.NewNop())
	_, err := defaultIMSServiceForStart(StartRequest{
		DeviceID: "dev-1",
		Prepared: &prepared,
	}, &prepared, &swu.Config{}, session)
	if err != nil {
		t.Fatalf("defaultIMSServiceForStart: %v", err)
	}

	if got.SupportedHeader != "path, sec-agree" || got.ContactAccessType != "wlan1" || got.ContactUserMode != "uuid" {
		t.Fatalf("unpreset REGISTER identity shape = %#v", got)
	}
	if got.ExpiresSeconds != 600000 || got.RegisterRouteMode != "omit" {
		t.Fatalf("unpreset REGISTER transaction shape = %#v", got)
	}
	if !got.IncludePANIAuthenticated || !got.UsePlainDigestPlaceholder {
		t.Fatalf("unpreset REGISTER phase/security flags = %#v", got)
	}
	if got.SMSRoutingMethod != "ip_sm_gw" || got.SMSRoutingGW != "sip:sms-gw.example.net" {
		t.Fatalf("unpreset SMS routing override = %#v", got)
	}
	wantIMEI := imscore.GenerateStableIMEI("262022617582708", "867435051081768", "")
	if got.IMEI != wantIMEI || got.IMEI[:8] != "86743505" {
		t.Fatalf("unpreset stable IMEI = %q want %q", got.IMEI, wantIMEI)
	}
	if got.LocalPort < 49152 || got.LocalPort > 65535 {
		t.Fatalf("unpreset initial SIP local port = %d", got.LocalPort)
	}
}

func TestDefaultIMSServiceForStartReturnsSIPTransportError(t *testing.T) {
	oldFactory := newSIPTransportForStart
	t.Cleanup(func() { newSIPTransportForStart = oldFactory })
	wantErr := errors.New("SIP network unavailable")
	newSIPTransportForStart = func(StartRequest, *identity.PreparedSession, *swu.Config, *swu.Session, imscore.SIPMessageConfig) (imscore.SIPTransport, error) {
		return nil, wantErr
	}
	prepared := identity.PreparedSession{
		Profile: identity.Profile{IMSI: "262022617582708", MCC: "262", MNC: "02"},
		IMSIdentity: identity.IMSIdentity{
			Domain: "ims.mnc002.mcc262.3gppnetwork.org",
		},
	}
	service, err := defaultIMSServiceForStart(StartRequest{Prepared: &prepared}, &prepared, &swu.Config{}, swu.NewSession(&swu.Config{}, zap.NewNop()))
	if service != nil || !errors.Is(err, wantErr) {
		t.Fatalf("service=%v err=%v want %v", service, err, wantErr)
	}
}

func TestSIPNetworkTransportConfigForStartDefaultsDiagnosticsOffAndPropagatesExplicitMode(t *testing.T) {
	session := swu.NewSession(&swu.Config{}, zap.NewNop())
	sipConfig := imscore.SIPMessageConfig{
		UserAgent: "vowifi-test", LocalHost: "2001:db8::10", LocalPort: 53520,
		RemoteAddr: "[2001:db8::20]:5060", Domain: "ims.example",
		RegistrarCandidates: []string{"[2001:db8::20]:5060", "[2001:db8::30]:5060"},
	}
	config := sipNetworkTransportConfigForStart(StartRequest{}, session, sipConfig)
	if config.Diagnostics.Mode != "" {
		t.Fatalf("default SIP diagnostics = %+v, want disabled", config.Diagnostics)
	}
	if config.RegistrarDomain != "ims.example" || !reflect.DeepEqual(config.RegistrarCandidates, sipConfig.RegistrarCandidates) {
		t.Fatalf("registrar discovery config not propagated: %+v", config)
	}

	request := StartRequest{SIPDiagnostics: SIPDiagnostics{
		Mode: "redacted", Path: "/tmp/vowifi-sip.log", MaxFileBytes: 4096, MaxBackups: 2,
	}}
	config = sipNetworkTransportConfigForStart(request, session, sipConfig)
	if config.Diagnostics.Mode != imscore.SIPDiagnosticModeRedacted ||
		config.Diagnostics.Path != request.SIPDiagnostics.Path ||
		config.Diagnostics.MaxFileBytes != 4096 || config.Diagnostics.MaxBackups != 2 {
		t.Fatalf("explicit SIP diagnostics not propagated: %+v", config.Diagnostics)
	}
}

func TestStartReturnsSWUConnectErrorWithoutTunnelReady(t *testing.T) {
	oldConnector := connectSWUForStart
	t.Cleanup(func() { connectSWUForStart = oldConnector })

	wantErr := errors.New("connect failed")
	connectSWUForStart = func(context.Context, *swu.Config, *zap.Logger) (*swu.Session, error) {
		return nil, wantErr
	}

	prepared := identity.PreparedSession{
		Profile:  identity.Profile{IMSI: "001010123456789", MCC: "001", MNC: "001"},
		EPDGAddr: "127.0.0.1:500",
	}
	inst, err := Start(context.Background(), StartRequest{
		DeviceID: "dev-1",
		Prepared: &prepared,
		SIM:      NewReaderSIMAdapter(runtimeHostTestAKAProvider{}),
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Start err = %v, want %v", err, wantErr)
	}
	st := inst.State()
	if st.TunnelReady || st.LastErrorClass != "swu_connect" || st.LastReason != "swu_connect_failed" {
		t.Fatalf("state after failure = %+v", st)
	}
}

type runtimeHostIMSReadyTestService struct {
	dispatch eventhost.Dispatcher
	started  chan struct{}
	release  chan struct{}
}

func (s *runtimeHostIMSReadyTestService) Start(context.Context) error {
	close(s.started)
	go func() {
		<-s.release
		s.dispatch.Dispatch(context.Background(), eventhost.IMSRegistered{DevID: "dev-1", IMSI: "001010123456789", Time: time.Now()})
	}()
	return nil
}

func (s *runtimeHostIMSReadyTestService) Close() error {
	select {
	case <-s.release:
	default:
		close(s.release)
	}
	return nil
}

func (s *runtimeHostIMSReadyTestService) SendSMSWithOptions(context.Context, string, string, messaging.SendOptions) (messaging.SendOutcome, error) {
	return messaging.SendOutcome{}, ErrNotImplemented
}

func (s *runtimeHostIMSReadyTestService) SendUSSD(context.Context, string) (*messaging.USSDResult, error) {
	return nil, ErrNotImplemented
}

func (s *runtimeHostIMSReadyTestService) ContinueUSSD(context.Context, string, string) (*messaging.USSDResult, error) {
	return nil, ErrNotImplemented
}

func (s *runtimeHostIMSReadyTestService) CancelUSSD(context.Context, string) error {
	return ErrNotImplemented
}

func (s *runtimeHostIMSReadyTestService) GetSMSDeliveryStatus(string) (*messaging.DeliveryStatus, error) {
	return nil, messaging.ErrDeliveryNotFound
}

func TestStartDoesNotWaitForIMSRegisterAndMarksReadyOnEvent(t *testing.T) {
	oldConnector := connectSWUForStart
	oldFactory := newIMSServiceForStart
	t.Cleanup(func() {
		connectSWUForStart = oldConnector
		newIMSServiceForStart = oldFactory
	})

	connectSWUForStart = func(ctx context.Context, cfg *swu.Config, logger *zap.Logger) (*swu.Session, error) {
		return swu.NewSession(cfg, logger), nil
	}
	started := make(chan struct{})
	release := make(chan struct{})
	newIMSServiceForStart = func(req StartRequest, _ *identity.PreparedSession, _ *swu.Config, _ *swu.Session) (messaging.Service, error) {
		return &runtimeHostIMSReadyTestService{dispatch: req.Dispatch, started: started, release: release}, nil
	}

	prepared := identity.PreparedSession{
		Profile:  identity.Profile{IMSI: "001010123456789", MCC: "001", MNC: "001"},
		EPDGAddr: "127.0.0.1:500",
	}
	inst, err := Start(context.Background(), StartRequest{
		DeviceID: "dev-1",
		Prepared: &prepared,
		SIM:      NewReaderSIMAdapter(runtimeHostTestAKAProvider{}),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		if err := inst.Stop(context.Background()); err != nil {
			t.Fatalf("Stop: %v", err)
		}
	}()
	select {
	case <-started:
	default:
		t.Fatal("IMS service was not started")
	}
	if st := inst.State(); !st.TunnelReady || st.IMSReady || st.SMSReady {
		t.Fatalf("state before IMS event = %+v", st)
	}

	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st := inst.State(); st.IMSReady && !st.SMSReady && st.LastReason == eventhost.EventTypeIMSRegistered {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("state after IMS event = %+v", inst.State())
}

func TestIMSRecoveryEventClearsRuntimeReadiness(t *testing.T) {
	inst := &Instance{
		state: State{DeviceID: "dev-1", IMSReady: true, SMSReady: true, LastReason: eventhost.EventTypeSMSReady},
		obs:   map[string]any{"ims_ready": true, "sms_ready": true},
	}
	inst.applyIMSRuntimeEvent(context.Background(), eventhost.IMSRecoveryNeeded{
		DevID:  "dev-1",
		Reason: "inbound_transport_failed",
		Time:   time.Now(),
	})
	state := inst.State()
	if state.IMSReady || state.SMSReady || state.LastReason != "inbound_transport_failed" {
		t.Fatalf("state after recovery event=%+v", state)
	}
	if inst.obs["ims_ready"] != false || inst.obs["sms_ready"] != false {
		t.Fatalf("observability after recovery event=%+v", inst.obs)
	}
}
