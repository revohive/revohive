package imscore

import (
	"errors"
	"strings"
	"testing"
)

func TestBuildOutboundMESSAGEUsesSMSCAndProtectedIMSRoute(t *testing.T) {
	const securityVerify = "ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=1;spi-s=2;port-c=62029;port-s=57549"
	svc := NewService(Config{
		DeviceID: "dev-1",
		IMSI:     "262021234567890",
		SMSC:     "+491710760000",
		SIP: SIPMessageConfig{
			Domain:             "ims.example",
			PublicIdentity:     "sip:262021234567890@ims.example",
			MCC:                "262",
			MNC:                "02",
			IMEI:               "356938031234561",
			DeviceModel:        "iphone15,4",
			LocalHost:          "2001:db8::10",
			LocalPort:          54972,
			Transport:          "udp",
			PAccessNetworkInfo: "IEEE-802.11;country=DE",
			ICSIRef:            defaultRegisterICSIRef,
			ContactUserMode:    "uuid",
			SecAgreeMode:       "required",
			SupportedHeader:    "path, sec-agree",
			AllowHeader:        "REGISTER, MESSAGE, SUBSCRIBE, NOTIFY",
		},
	})
	svc.setAssociatedPublicAOR("sip:+4915229245451@ims.example")
	svc.securityVerifyHeader = securityVerify
	svc.securityInstallMu.Lock()
	svc.ipsec3gppInstalled = true
	svc.protectedRoute = protectedSIPRoute{
		RemoteIP:    "2001:db8::20",
		LocalPortC:  62029,
		LocalPortS:  57549,
		RemotePortS: 6000,
	}
	svc.securityInstallMu.Unlock()

	req, err := svc.buildOutboundMESSAGE(OutboundSMSMessage{
		MessageID: "msg-1",
		To:        "+4915112345678",
		PartNo:    1,
		CallID:    "call-1",
		CSeq:      7,
		RPDU:      []byte{0x00, 0x01, 0x02},
	})
	if err != nil {
		t.Fatalf("buildOutboundMESSAGE: %v", err)
	}
	if got := req.Recipient.String(); got != "sip:+491710760000@ims.example;user=phone" {
		t.Fatalf("request URI=%q", got)
	}
	if to := req.To(); to == nil || to.Address.String() != req.Recipient.String() {
		t.Fatalf("To=%v request URI=%q", to, req.Recipient.String())
	}
	if req.Transport() != "TCP" {
		t.Fatalf("transport=%q", req.Transport())
	}
	if via := req.Via(); via == nil || via.Port != 62029 || !strings.EqualFold(via.Transport, "TCP") {
		t.Fatalf("Via=%v", via)
	}
	if contact := req.Contact(); contact == nil || contact.Address.Port != 57549 || contact.Address.User != svc.contactUser {
		t.Fatalf("Contact=%v", contact)
	}
	if from := req.From(); from == nil || from.Address.User != "+4915229245451" {
		t.Fatalf("From=%v", from)
	}
	if cseq := req.CSeq(); cseq == nil || cseq.SeqNo != 7 {
		t.Fatalf("CSeq=%v", cseq)
	}

	wire := req.String()
	for _, want := range []string{
		"MESSAGE sip:+491710760000@ims.example;user=phone SIP/2.0\r\n",
		"Route: <sip:[2001:db8::20]:6000;lr>\r\n",
		"Require: sec-agree\r\n",
		"Proxy-Require: sec-agree\r\n",
		"Content-Type: application/vnd.3gpp.sms\r\n",
		"Accept-Contact: *;+g.3gpp.smsip;explicit;require\r\n",
		"Request-Disposition: no-fork\r\n",
		"P-Preferred-Identity: <sip:+4915229245451@ims.example>\r\n",
		"Security-Verify: " + securityVerify + "\r\n",
		"P-Preferred-Service: " + defaultSMSPPreferredService + "\r\n",
		"P-Access-Network-Info: IEEE-802.11;country=DE\r\n",
		"Supported: path, 100rel, replaces, gruu, sec-agree\r\n",
		"Allow: " + defaultSMSMESSAGEAllowHeader + "\r\n",
		"Content-Length: 3\r\n",
	} {
		if !strings.Contains(wire, want) {
			t.Fatalf("wire missing %q:\n%s", want, wire)
		}
	}
	if strings.Contains(wire, "P-Preferred-Service: "+defaultRegisterICSIRef) {
		t.Fatalf("wire reuses encoded REGISTER ICSI feature tag as P-Preferred-Service:\n%s", wire)
	}
}

func TestOutboundSMSRequestURIUsesCarrierRoutingPolicy(t *testing.T) {
	tests := []struct {
		name   string
		method string
		gw     string
		want   string
	}{
		{name: "default smsc sip uri", want: "sip:+491710760000@ims.example;user=phone"},
		{name: "sip without user phone", method: "sip_uri_no_user_phone", want: "sip:+491710760000@ims.example"},
		{name: "tel uri", method: "tel_uri_smsc", want: "tel:+491710760000"},
		{name: "tel uri alias", method: "tel_uri", want: "tel:+491710760000"},
		{name: "ip sm gateway", method: "ip_sm_gw", gw: "sip:sms-gw.example.net", want: "sip:sms-gw.example.net"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := NewService(Config{
				SMSC: "+491710760000",
				SIP: SIPMessageConfig{
					Domain:           "ims.example",
					SMSRoutingMethod: tt.method,
					SMSRoutingGW:     tt.gw,
				},
			})
			uri, err := svc.outboundSMSRequestURI()
			if err != nil {
				t.Fatalf("outboundSMSRequestURI: %v", err)
			}
			if got := uri.String(); got != tt.want {
				t.Fatalf("URI=%q want %q", got, tt.want)
			}
		})
	}
}

func TestOutboundSMSRequestURIRequiresSMSC(t *testing.T) {
	svc := NewService(Config{SIP: SIPMessageConfig{Domain: "ims.example"}})
	if _, err := svc.outboundSMSRequestURI(); !errors.Is(err, ErrSMSCUnavailable) {
		t.Fatalf("err=%v", err)
	}
}

func TestSMSMESSAGEsShareMonotonicSIPCSeq(t *testing.T) {
	svc := NewService(Config{
		IMSI: "+4915229245451",
		SMSC: "+491710760000",
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
			LocalPort: 5090,
		},
	})

	first, err := svc.buildOutboundMESSAGE(OutboundSMSMessage{To: "+4915112345678", CallID: "out-1", RPDU: []byte{0x00}})
	if err != nil {
		t.Fatalf("first outbound MESSAGE: %v", err)
	}
	ack, err := svc.buildRPAckMESSAGE(inboundSMSRequestForTest([]byte{0x01}, "in-1"), 1)
	if err != nil {
		t.Fatalf("RP-ACK MESSAGE: %v", err)
	}
	second, err := svc.buildOutboundMESSAGE(OutboundSMSMessage{To: "+4915112345678", CallID: "out-2", RPDU: []byte{0x00}})
	if err != nil {
		t.Fatalf("second outbound MESSAGE: %v", err)
	}

	if got := []uint32{first.CSeq().SeqNo, ack.CSeq().SeqNo, second.CSeq().SeqNo}; got[0] != 1 || got[1] != 2 || got[2] != 3 {
		t.Fatalf("CSeq sequence=%v want [1 2 3]", got)
	}
	if wire := first.String(); strings.Contains(wire, "Require: sec-agree\r\n") || strings.Contains(wire, "Security-Verify:") {
		t.Fatalf("unprotected MESSAGE contains protected-mode headers:\n%s", wire)
	} else if !strings.Contains(wire, "Supported: "+defaultSMSMESSAGESupportedHeader+"\r\n") {
		t.Fatalf("unprotected MESSAGE supported policy mismatch:\n%s", wire)
	}
	if contact := first.Contact(); contact == nil || contact.Address.Port != 5090 {
		t.Fatalf("unprotected Contact=%v want local SIP port 5090", contact)
	}
}
