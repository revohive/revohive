package runtimehost

import (
	"errors"
	"net"
	"reflect"
	"testing"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"github.com/iniwex5/vowifi-go/internal/ims"
	"github.com/iniwex5/vowifi-go/internal/siptransport"
	"github.com/iniwex5/vowifi-go/internal/swu"
	"github.com/iniwex5/vowifi-go/runtimehost/carrier"
	"github.com/iniwex5/vowifi-go/runtimehost/identity"
	"go.uber.org/zap"
)

func testPtr[T any](value T) *T {
	return &value
}

func TestDefaultIMSServiceForStartPropagatesCarrierRegisterOverrides(t *testing.T) {
	oldFactory := newSIPTransportForStart
	t.Cleanup(func() { newSIPTransportForStart = oldFactory })

	var got ims.SIPMessageConfig
	newSIPTransportForStart = func(_ StartRequest, _ *identity.PreparedSession, _ *swu.Config, _ *swu.Session, sipCfg ims.SIPMessageConfig) (ims.SIPTransport, error) {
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
			IMSRegister: carrier.IMSRegisterOverrides{
				SupportedHeader:             testPtr("path"),
				AllowHeader:                 testPtr("REGISTER, MESSAGE"),
				ICSIRef:                     testPtr("urn%3Acustom"),
				SMSRoutingMethod:            testPtr("ip_sm_gw"),
				SMSRoutingGW:                testPtr("sip:sms-gw.example.net"),
				ContactAccessType:           testPtr("wlan1"),
				ContactUserMode:             testPtr("uuid"),
				ExpiresSeconds:              testPtr(600000),
				RegisterRouteMode:           testPtr("omit"),
				ContactParamOrder:           []string{"audio", "smsip"},
				IncludePANIOnBootstrap:      testPtr(true),
				SecAgreeMode:                testPtr("off"),
				UsePlainDigestPlaceholder:   testPtr(true),
				StrictSecurityServerOffer:   &strictSecurityServerOffer,
				EnableInitialRejectFallback: testPtr(true),
				RegisterPolicy: &carrier.IMSRegisterPolicyOverrides{
					TemporaryStatusCodes:             []int{480, 503},
					ForbiddenStatusCodes:             []int{403},
					InitialRejectFallbackStatusCodes: []int{400, 403},
					TemporaryRetrySeconds:            testPtr(17),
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
	if !got.EnableInitialRejectFallback ||
		!reflect.DeepEqual(got.RegisterPolicy.TemporaryStatusCodes, []int{480, 503}) ||
		!reflect.DeepEqual(got.RegisterPolicy.ForbiddenStatusCodes, []int{403}) ||
		!reflect.DeepEqual(got.RegisterPolicy.InitialRejectFallbackStatusCodes, []int{400, 403}) ||
		got.RegisterPolicy.TemporaryRetrySeconds != 17 {
		t.Fatalf("REGISTER failure policy not propagated: %#v", got)
	}
	if got.ContactAccessType != "wlan1" || got.ContactUserMode != "uuid" || got.ExpiresSeconds != 600000 || got.RegisterRouteMode != "omit" {
		t.Fatalf("carrier register shape not propagated: %#v", got)
	}
	if !got.IncludePANIOnBootstrap {
		t.Fatalf("carrier register phase/security flags not propagated: %#v", got)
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
	cfg := ims.SIPMessageConfig{RemoteAddr: "198.51.100.10:5060"}
	want := []string{"198.51.100.20:5060", "198.51.100.30:5060"}
	applyRegistrarCandidatesFromTransport(&cfg, runtimeHostRegistrarTransportStub{candidates: want})
	if cfg.RemoteAddr != want[0] || !reflect.DeepEqual(cfg.RegistrarCandidates, want) {
		t.Fatalf("SIP registrar config=%+v want candidates %v", cfg, want)
	}
}

func TestDefaultIMSServiceForStartUsesCarrierNeutralRegisterProfile(t *testing.T) {
	oldFactory := newSIPTransportForStart
	t.Cleanup(func() { newSIPTransportForStart = oldFactory })

	var got ims.SIPMessageConfig
	newSIPTransportForStart = func(_ StartRequest, _ *identity.PreparedSession, _ *swu.Config, _ *swu.Session, sipCfg ims.SIPMessageConfig) (ims.SIPTransport, error) {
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
			IMSRegister: carrier.IMSRegisterOverrides{
				SMSRoutingMethod: testPtr("ip_sm_gw"),
				SMSRoutingGW:     testPtr("sip:sms-gw.example.net"),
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

	if got.SupportedHeader != "protected,sec-agree" || got.ContactAccessType != "IEEE-802.11" || got.ContactUserMode != "" {
		t.Fatalf("neutral REGISTER identity shape = %#v", got)
	}
	if got.ExpiresSeconds != 3600 || got.RegisterRouteMode != "" {
		t.Fatalf("neutral REGISTER transaction shape = %#v", got)
	}
	if got.IncludePANIOnBootstrap || got.UsePlainDigestPlaceholder || got.StrictSecurityServerOffer == nil || !*got.StrictSecurityServerOffer {
		t.Fatalf("neutral REGISTER phase/security flags = %#v", got)
	}
	if got.SMSRoutingMethod != "ip_sm_gw" || got.SMSRoutingGW != "sip:sms-gw.example.net" {
		t.Fatalf("neutral SMS routing override = %#v", got)
	}
	if got.IMEI != "867435051081768" {
		t.Fatalf("neutral profile changed the real device IMEI: %q", got.IMEI)
	}
	if got.LocalPort < 49152 || got.LocalPort > 65535 {
		t.Fatalf("neutral initial SIP local port = %d", got.LocalPort)
	}
}

func TestDefaultIMSServiceForStartReturnsSIPTransportError(t *testing.T) {
	oldFactory := newSIPTransportForStart
	t.Cleanup(func() { newSIPTransportForStart = oldFactory })
	wantErr := errors.New("SIP network unavailable")
	newSIPTransportForStart = func(StartRequest, *identity.PreparedSession, *swu.Config, *swu.Session, ims.SIPMessageConfig) (ims.SIPTransport, error) {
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
	sipConfig := ims.SIPMessageConfig{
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
	if config.MTU != 0 {
		t.Fatalf("direct transport MTU override = %d, want default", config.MTU)
	}

	proxyConfig := sipNetworkTransportConfigForStart(StartRequest{Proxy: &ProxyConfig{Enabled: true}}, session, sipConfig)
	if proxyConfig.MTU != socks5InnerMTU {
		t.Fatalf("SOCKS5 transport MTU = %d, want %d", proxyConfig.MTU, socks5InnerMTU)
	}

	request := StartRequest{SIPDiagnostics: SIPDiagnostics{
		Mode: "redacted", Path: "/tmp/vowifi-sip.log", MaxFileBytes: 4096, MaxBackups: 2,
	}}
	config = sipNetworkTransportConfigForStart(request, session, sipConfig)
	if config.Diagnostics.Mode != siptransport.SIPDiagnosticModeRedacted ||
		config.Diagnostics.Path != request.SIPDiagnostics.Path ||
		config.Diagnostics.MaxFileBytes != 4096 || config.Diagnostics.MaxBackups != 2 {
		t.Fatalf("explicit SIP diagnostics not propagated: %+v", config.Diagnostics)
	}
}
