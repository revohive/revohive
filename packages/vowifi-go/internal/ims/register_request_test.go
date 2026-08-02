package ims

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/iniwex5/vowifi-go/internal/ipsec3gpp"
)

func TestBuildREGISTERUsesCarrierNeutralDefaultProfile(t *testing.T) {
	svc := NewService(Config{
		DeviceID: "dev-1",
		IMSI:     "262022617582708",
		SIP: SIPMessageConfig{
			Domain:      "ims.mnc002.mcc262.3gppnetwork.org",
			MCC:         "262",
			MNC:         "02",
			IMEI:        "867435051081768",
			DeviceModel: "iphone15,4",
			LocalHost:   "192.0.2.10",
			LocalPort:   5060,
			RemoteAddr:  "[2a01:8f0:400:524::5]:5060",
			Transport:   "udp",
		},
	})

	req, err := svc.buildREGISTER("", 1)
	if err != nil {
		t.Fatalf("buildREGISTER: %v", err)
	}
	wire := req.String()
	for _, want := range []string{
		fmt.Sprintf(`Contact: <sip:262022617582708@192.0.2.10:%d;transport=udp>`, svc.securityClientPortS),
		`+g.3gpp.accesstype="IEEE-802.11"`,
		`+sip.instance="<urn:gsma:imei:86743505-108176-8>"`,
		`;audio`,
		`;+g.3gpp.smsip`,
		`+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel,urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.msg,urn%3Aurn-7%3A3gpp-service.ims.icsi.oma.cpm.sms"`,
		"Require: sec-agree\r\n",
		"Proxy-Require: sec-agree\r\n",
		"Supported: protected,sec-agree\r\n",
		"Allow: " + defaultRegisterAllowHeader + "\r\n",
		"Security-Client: ipsec-3gpp; alg=hmac-md5-96; ealg=des-ede3-cbc; spi-c=",
		"ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=",
		"User-Agent: iOS/18.2.1 iPhone (iPhone15,4)\r\n",
		"Route: <sip:[2a01:8f0:400:524::5]:5060;lr;transport=udp>\r\n",
	} {
		if !strings.Contains(wire, want) {
			t.Fatalf("REGISTER missing %q:\n%s", want, wire)
		}
	}
	securityClient := req.GetHeader("Security-Client")
	if securityClient == nil {
		t.Fatal("REGISTER missing Security-Client")
	}
	mechanisms, err := ipsec3gpp.ParseSecurityMechanisms(securityClient.Value())
	if err != nil || len(mechanisms) != len(defaultRegisterSecurityMechanisms) {
		t.Fatalf("Security-Client mechanisms=%+v err=%v", mechanisms, err)
	}
	for _, mechanism := range mechanisms {
		if mechanism.SPIc == 0 || mechanism.SPIs == 0 || mechanism.SPIc == mechanism.SPIs ||
			mechanism.PortC == 0 || mechanism.PortS == 0 || mechanism.PortC == mechanism.PortS {
			t.Fatalf("incomplete Security-Client mechanism: %+v", mechanism)
		}
	}
	// IMS AKA requires the initial REGISTER to advertise the IMPI via a bootstrap
	// digest with empty response and nonce, so the S-CSCF can issue the challenge.
	// Field order mirrors the reference client (binary rodata 0x25b7bd2).
	wantBootstrap := `Digest uri="sip:ims.mnc002.mcc262.3gppnetwork.org",username="262022617582708@ims.mnc002.mcc262.3gppnetwork.org",algorithm=AKAv1-MD5,response="",realm="ims.mnc002.mcc262.3gppnetwork.org",nonce=""`
	if auth := req.GetHeader("Authorization"); auth == nil {
		t.Fatal("initial REGISTER must carry bootstrap Authorization")
	} else if auth.Value() != wantBootstrap {
		t.Fatalf("bootstrap Authorization=%q want %q", auth.Value(), wantBootstrap)
	}
	if cni := req.GetHeader("Cellular-Network-Info"); cni != nil {
		t.Fatalf("initial REGISTER must not carry Cellular-Network-Info: %s", cni.Value())
	}
	if pani := req.GetHeader("P-Access-Network-Info"); pani != nil {
		t.Fatalf("neutral bootstrap REGISTER must defer PANI until authentication: %s", pani.Value())
	}
	if route := req.GetHeader("Route"); route == nil || route.Value() != "<sip:[2a01:8f0:400:524::5]:5060;lr;transport=udp>" {
		t.Fatalf("Route=%v", route)
	}
	contact := req.GetHeader("Contact")
	if contact == nil {
		t.Fatal("REGISTER missing Contact")
	}
	contactValue := contact.Value()
	ordered := []string{
		`+g.3gpp.accesstype="IEEE-802.11"`,
		`+sip.instance="<urn:gsma:imei:86743505-108176-8>"`,
		`;audio`,
		`;+g.3gpp.smsip`,
		`+g.3gpp.icsi-ref="`,
	}
	last := -1
	for _, part := range ordered {
		idx := strings.Index(contactValue, part)
		if idx < 0 {
			t.Fatalf("Contact missing %q: %s", part, contactValue)
		}
		if idx <= last {
			t.Fatalf("Contact order mismatch: %s", contactValue)
		}
		last = idx
	}
}

func TestBuildREGISTERSupportsExplicitProfileOverrides(t *testing.T) {
	svc := NewService(Config{
		IMSI: "262022617582708",
		SIP: SIPMessageConfig{
			Domain:                    "ims.mnc002.mcc262.3gppnetwork.org",
			MCC:                       "262",
			MNC:                       "02",
			IMEI:                      "867435051081768",
			DeviceModel:               "iphone15,4",
			LocalHost:                 "2a00:20:80f5:1::10",
			LocalPort:                 5060,
			RemoteAddr:                "[2a01:8f0:400:955::5]:5060",
			Transport:                 "udp",
			SupportedHeader:           "path, sec-agree",
			ContactAccessType:         "wlan1",
			ContactUserMode:           "uuid",
			ExpiresSeconds:            600000,
			RegisterRouteMode:         "omit",
			UsePlainDigestPlaceholder: true,
			SecurityClientSPI:         2598682164,
			SecurityClientSPIs:        4014258191,
			SecurityClientPort:        50961,
			SecurityClientPortS:       50366,
		},
	})

	req, err := svc.buildREGISTER("", 1)
	if err != nil {
		t.Fatalf("buildREGISTER: %v", err)
	}
	wire := req.String()
	for _, want := range []string{
		"CSeq: 1 REGISTER\r\n",
		"Expires: 600000\r\n",
		"Supported: path, sec-agree\r\n",
		`+g.3gpp.accesstype="wlan1"`,
		`+sip.instance="<urn:gsma:imei:86743505-108176-8>"`,
		"Security-Client: ipsec-3gpp; alg=hmac-md5-96; ealg=des-ede3-cbc; spi-c=2598682164; spi-s=4014258191; port-c=50961; port-s=50366",
		"ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=2598682164; spi-s=4014258191; port-c=50961; port-s=50366",
	} {
		if !strings.Contains(wire, want) {
			t.Fatalf("REGISTER missing %q:\n%s", want, wire)
		}
	}
	contact := registerHeaderValueForLog(req, "Contact")
	if !regexp.MustCompile(`^<sip:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}@\[2a00:20:80f5:1::10\]:50366;transport=udp>`).MatchString(contact) {
		t.Fatalf("Contact does not use the requested UUID/port shape: %s", contact)
	}
	auth := registerHeaderValueForLog(req, "Authorization")
	wantAuth := `Digest uri="sip:ims.mnc002.mcc262.3gppnetwork.org",username="262022617582708@ims.mnc002.mcc262.3gppnetwork.org",response="",realm="ims.mnc002.mcc262.3gppnetwork.org",nonce=""`
	if auth != wantAuth {
		t.Fatalf("Authorization=%q want %q", auth, wantAuth)
	}
	for _, forbidden := range []string{"Route:", "P-Access-Network-Info:", "algorithm=AKAv1-MD5", "prot=esp", "mod=trans"} {
		if strings.Contains(wire, forbidden) {
			t.Fatalf("initial REGISTER unexpectedly contains %q:\n%s", forbidden, wire)
		}
	}

	authReq, err := svc.buildREGISTER(`Digest username="subscriber"`, 2)
	if err != nil {
		t.Fatalf("buildREGISTER(auth): %v", err)
	}
	if got := registerHeaderValueForLog(authReq, "P-Access-Network-Info"); got != "IEEE-802.11;country=DE" {
		t.Fatalf("authenticated P-Access-Network-Info=%q", got)
	}
}

func TestBuildREGISTERHonorsSecAgreeOff(t *testing.T) {
	svc := NewService(Config{
		DeviceID: "dev-1",
		IMSI:     "001010123456789",
		SIP: SIPMessageConfig{
			Domain:       "ims.example",
			SecAgreeMode: "off",
			LocalHost:    "192.0.2.10",
		},
	})

	req, err := svc.buildREGISTER("", 1)
	if err != nil {
		t.Fatalf("buildREGISTER: %v", err)
	}
	wire := req.String()
	for _, forbidden := range []string{
		"Require: sec-agree\r\n",
		"Proxy-Require: sec-agree\r\n",
		"Security-Client:",
		"Supported: protected,sec-agree\r\n",
	} {
		if strings.Contains(wire, forbidden) {
			t.Fatalf("REGISTER unexpectedly contains %q:\n%s", forbidden, wire)
		}
	}
	if !strings.Contains(wire, "Supported: path\r\n") {
		t.Fatalf("REGISTER missing Supported path:\n%s", wire)
	}
}
