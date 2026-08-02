package sipkit

import (
	"strings"
	"testing"

	"github.com/emiago/sipgo/sip"
)

func TestBuildIMSRequest(t *testing.T) {
	req, err := BuildIMSRequest(IMSRequestConfig{
		Method:     sip.MESSAGE,
		RequestURI: SIPURI("+12345", "ims.example"),
		From:       SIPURI("001010123456789", "ims.example"),
		To:         SIPURI("+12345", "ims.example"),
		Contact:    SIPURI("001010123456789", "192.0.2.10"),
		CallID:     "call-1",
		FromTag:    "from-tag-1",
		CSeq:       7,
		LocalHost:  "192.0.2.10",
		LocalPort:  5060,
		Branch:     "z9hG4bK-test",
		Transport:  "udp",
		Headers: []Header{
			{Name: "Content-Type", Value: "application/vnd.3gpp.sms"},
			{Name: "P-Preferred-Service", Value: "urn:urn-7:3gpp-service.ims.icsi.mmtel"},
		},
		Body: []byte{0x00, 0x01, 0x02},
	})
	if err != nil {
		t.Fatalf("BuildIMSRequest: %v", err)
	}
	wire := req.String()
	for _, want := range []string{
		"MESSAGE sip:+12345@ims.example SIP/2.0\r\n",
		"Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-test;rport\r\n",
		"From: <sip:001010123456789@ims.example>;tag=from-tag-1\r\n",
		"Call-ID: call-1\r\n",
		"CSeq: 7 MESSAGE\r\n",
		"Content-Type: application/vnd.3gpp.sms\r\n",
		"Content-Length: 3\r\n",
	} {
		if !strings.Contains(wire, want) {
			t.Fatalf("wire missing %q:\n%s", want, wire)
		}
	}
}
