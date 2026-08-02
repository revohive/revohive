package runtimehost

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"github.com/iniwex5/vowifi-go/internal/swu"
	"github.com/iniwex5/vowifi-go/runtimehost/identity"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"go.uber.org/zap"
)

func TestSWUInnerNetworkChangeRebindsIMSWithoutReplacingSession(t *testing.T) {
	oldConnector := connectSWUForStart
	oldFactory := newIMSServiceForStart
	t.Cleanup(func() {
		connectSWUForStart = oldConnector
		newIMSServiceForStart = oldFactory
	})

	var gotCfg *swu.Config
	var connectedSession *swu.Session
	connectSWUForStart = func(_ context.Context, cfg *swu.Config, logger *zap.Logger) (*swu.Session, error) {
		gotCfg = cfg
		connectedSession = swu.NewSession(cfg, logger)
		return connectedSession, nil
	}
	var services []*runtimeHostRebindTestService
	var factorySessions []*swu.Session
	newIMSServiceForStart = func(_ StartRequest, _ *identity.PreparedSession, _ *swu.Config, session *swu.Session) (messaging.Service, error) {
		service := &runtimeHostRebindTestService{}
		services = append(services, service)
		factorySessions = append(factorySessions, session)
		return service, nil
	}
	reconnect := make(chan string, 1)
	prepared := identity.PreparedSession{
		Profile:  identity.Profile{IMSI: "001010123456789", MCC: "001", MNC: "01"},
		EPDGAddr: "127.0.0.1:500",
	}
	inst, err := Start(context.Background(), StartRequest{
		DeviceID: "dev-1",
		TraceID:  "trace-rebind",
		Prepared: &prepared,
		SIM:      NewReaderSIMAdapter(runtimeHostTestAKAProvider{}),
		ReconnectHandler: func(reason string) {
			reconnect <- reason
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if gotCfg == nil || gotCfg.OnInnerNetworkChange == nil {
		t.Fatal("SWu inner-network change callback was not wired")
	}
	if len(services) != 1 || inst.Service() != services[0] {
		t.Fatalf("initial IMS services=%d active=%T", len(services), inst.Service())
	}

	change := swu.InnerNetworkChange{
		Previous: ikev2.CPConfig{IPv6Addrs: []net.IP{net.ParseIP("2001:db8::10")}},
		Current:  ikev2.CPConfig{IPv6Addrs: []net.IP{net.ParseIP("2001:db8::11")}},
	}
	if err := gotCfg.OnInnerNetworkChange(context.Background(), change); err != nil {
		t.Fatalf("OnInnerNetworkChange: %v", err)
	}
	if len(services) != 2 {
		t.Fatalf("IMS service creations=%d want 2", len(services))
	}
	if len(factorySessions) != 2 || factorySessions[0] != connectedSession || factorySessions[1] != connectedSession {
		t.Fatal("IMS rebind did not reuse the established SWu session")
	}
	if inst.Service() != services[1] {
		t.Fatal("runtimehost did not publish the rebound IMS service")
	}
	if inst.swuSession != connectedSession {
		t.Fatal("IMS rebind replaced the established SWu session")
	}
	if starts, networkCloses, closes := services[0].snapshot(); starts != 1 || networkCloses != 1 || closes != 0 {
		t.Fatalf("old IMS lifecycle starts=%d network_closes=%d closes=%d", starts, networkCloses, closes)
	}
	if starts, networkCloses, closes := services[1].snapshot(); starts != 1 || networkCloses != 0 || closes != 0 {
		t.Fatalf("new IMS lifecycle starts=%d network_closes=%d closes=%d", starts, networkCloses, closes)
	}
	state := inst.State()
	if !state.TunnelReady || state.IMSReady || state.SMSReady || state.LastReason != "swu_inner_network_rebind" {
		t.Fatalf("state after IMS rebind = %+v", state)
	}
	select {
	case reason := <-reconnect:
		t.Fatalf("successful IMS-only rebind requested full reconnect: %s", reason)
	default:
	}
	if err := inst.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if _, _, closes := services[1].snapshot(); closes != 1 {
		t.Fatalf("active rebound IMS normal closes=%d want 1", closes)
	}
}

func TestSWUInnerNetworkRebindFailureReturnsErrorForFullRecovery(t *testing.T) {
	oldFactory := newIMSServiceForStart
	t.Cleanup(func() { newIMSServiceForStart = oldFactory })
	wantErr := errors.New("replacement IMS unavailable")
	newIMSServiceForStart = func(StartRequest, *identity.PreparedSession, *swu.Config, *swu.Session) (messaging.Service, error) {
		return nil, wantErr
	}

	session := swu.NewSession(&swu.Config{}, zap.NewNop())
	defer session.Close()
	oldService := &runtimeHostRebindTestService{}
	inst := &Instance{
		state:      State{DeviceID: "dev-1", Phase: PhaseReady, TunnelReady: true},
		service:    oldService,
		swuSession: session,
		obs:        map[string]any{"sms_service": true},
	}
	err := inst.rebindIMSAfterSWuNetworkChange(
		context.Background(),
		StartRequest{DeviceID: "dev-1", TraceID: "trace-rebind-failure"},
		&identity.PreparedSession{},
		&swu.Config{},
		session,
		swu.InnerNetworkChange{},
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("rebind error = %v, want %v", err, wantErr)
	}
	if inst.Service() != nil {
		t.Fatal("failed replacement left the obsolete IMS service active")
	}
	if inst.swuSession != session {
		t.Fatal("failed IMS rebind mutated SWu ownership before recovery")
	}
	if _, networkCloses, closes := oldService.snapshot(); networkCloses != 1 || closes != 0 {
		t.Fatalf("old IMS close mode network=%d normal=%d", networkCloses, closes)
	}
	if state := inst.State(); !state.TunnelReady || state.LastReason != "swu_inner_network_rebind" {
		t.Fatalf("failed rebind state = %+v", state)
	}
}
