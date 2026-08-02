package runtimehost

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/engine/sim"
	"github.com/iniwex5/vowifi-go/engine/swu"
	"github.com/iniwex5/vowifi-go/internal/vowifi/imscore"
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

func TestStartConnectsSWUAndMarksTunnelReady(t *testing.T) {
	oldConnector := connectSWUForStart
	t.Cleanup(func() { connectSWUForStart = oldConnector })

	var gotCfg *swu.Config
	connectSWUForStart = func(ctx context.Context, cfg *swu.Config, logger *zap.Logger) (*swu.Session, error) {
		gotCfg = cfg
		return swu.NewSession(cfg, logger), nil
	}

	prepared := identity.PreparedSession{
		Profile: identity.Profile{IMSI: "001010123456789", MCC: "001", MNC: "01"},
		EffectiveCarrier: carrier.EffectiveCarrierConfig{
			IPStack:               "ipv4",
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
	newSIPTransportForStart = func(_ StartRequest, _ *identity.PreparedSession, _ *swu.Config, _ *swu.Session, sipCfg imscore.SIPMessageConfig) imscore.SIPTransport {
		got = sipCfg
		return nil
	}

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
				SupportedHeader:           "path",
				AllowHeader:               "REGISTER, MESSAGE",
				ICSIRef:                   "urn%3Acustom",
				ContactParamOrder:         []string{"audio", "smsip"},
				SecAgreeMode:              "off",
				UsePlainDigestPlaceholder: true,
			},
		},
	}
	session := swu.NewSession(&swu.Config{}, zap.NewNop())
	_ = defaultIMSServiceForStart(StartRequest{
		DeviceID: "dev-1",
		Prepared: &prepared,
	}, &prepared, &swu.Config{}, session)

	if got.Domain != "ims.example" || got.PrivateIdentity != "001010123456789@ims.example" || got.PublicIdentity != "sip:001010123456789@ims.example" {
		t.Fatalf("IMS identity not propagated: %#v", got)
	}
	if !reflect.DeepEqual(got.ContactParamOrder, []string{"audio", "smsip"}) {
		t.Fatalf("ContactParamOrder = %#v", got.ContactParamOrder)
	}
	if got.SupportedHeader != "path" || got.AllowHeader != "REGISTER, MESSAGE" || got.ICSIRef != "urn%3Acustom" || got.SecAgreeMode != "off" {
		t.Fatalf("register template not propagated: %#v", got)
	}
	if !got.UsePlainDigestPlaceholder {
		t.Fatalf("UsePlainDigestPlaceholder not propagated: %#v", got)
	}
	if got.UserAgent != "iOS/18.2.1 iPhone (iPhone15,4)" {
		t.Fatalf("UserAgent = %q", got.UserAgent)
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
	newIMSServiceForStart = func(req StartRequest, _ *identity.PreparedSession, _ *swu.Config, _ *swu.Session) messaging.Service {
		return &runtimeHostIMSReadyTestService{dispatch: req.Dispatch, started: started, release: release}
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
