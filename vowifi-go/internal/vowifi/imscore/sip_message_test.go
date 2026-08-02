package imscore

import (
	"strings"
	"testing"
)

func TestBuildOutboundMESSAGE(t *testing.T) {
	svc := NewService(Config{
		DeviceID: "dev-1",
		IMSI:     "001010123456789",
		SIP: SIPMessageConfig{
			Domain:             "ims.example",
			MCC:                "310",
			MNC:                "260",
			IMEI:               "356938031234561",
			LocalHost:          "192.0.2.10",
			LocalPort:          5060,
			Transport:          "udp",
			PAccessNetworkInfo: "IEEE-802.11;country=US",
			ICSIRef:            "urn:urn-7:3gpp-service.ims.icsi.mmtel",
		},
	})
	req, err := svc.buildOutboundMESSAGE(OutboundSMSMessage{
		MessageID: "msg-1",
		To:        "+12345",
		PartNo:    1,
		CallID:    "call-1",
		RPDU:      []byte{0x00, 0x01, 0x02},
	})
	if err != nil {
		t.Fatalf("buildOutboundMESSAGE: %v", err)
	}
	wire := req.String()
	for _, want := range []string{
		"MESSAGE sip:+12345@ims.example;user=phone SIP/2.0\r\n",
		"Content-Type: application/vnd.3gpp.sms\r\n",
		"Accept-Contact: *;+g.3gpp.smsip;explicit;require\r\n",
		"P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel\r\n",
		"P-Access-Network-Info: IEEE-802.11;country=US\r\n",
		`+sip.instance=<urn:gsma:imei:35693803-123456-1>`,
		"+g.3gpp.smsip",
		"Content-Length: 3\r\n",
	} {
		if !strings.Contains(wire, want) {
			t.Fatalf("wire missing %q:\n%s", want, wire)
		}
	}
}
