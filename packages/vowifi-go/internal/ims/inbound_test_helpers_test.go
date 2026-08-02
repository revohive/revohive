package ims

import (
	"strings"
	"testing"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/smscodec"
	smspdu "github.com/warthog618/sms"
)

func buildDeliverTPDUForTest(t *testing.T, from, text string) []byte {
	t.Helper()
	pdus := buildDeliverTPDUsForTest(t, from, text)
	if len(pdus) != 1 {
		t.Fatalf("deliver parts=%d", len(pdus))
	}
	return pdus[0]
}

func buildDeliverTPDUsForTest(t *testing.T, from, text string) [][]byte {
	t.Helper()
	pdus, err := smspdu.Encode([]byte(text), smspdu.AsDeliver, smspdu.From(from))
	if err != nil {
		t.Fatalf("Encode deliver: %v", err)
	}
	out := make([][]byte, 0, len(pdus))
	for i := range pdus {
		b, err := pdus[i].MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary deliver: %v", err)
		}
		out = append(out, b)
	}
	return out
}

func statusReportTPDUForTest(status byte) []byte {
	return []byte{
		0x02, 0x42, 0x04, 0x91, 0x36, 0x19, 0x51, 0x50, 0x71, 0x32, 0x20,
		0x05, 0x23, 0x51, 0x40, 0x81, 0x32, 0x20, 0x05, 0x42, status,
	}
}

func buildMTRPDUForTest(t *testing.T, messageRef byte, tpdu []byte, originator string) []byte {
	t.Helper()
	addr, err := smscodec.EncodeAddress(originator)
	if err != nil {
		t.Fatalf("EncodeAddress: %v", err)
	}
	if len(tpdu) > 255 {
		t.Fatalf("TPDU too large: %d", len(tpdu))
	}
	out := []byte{smscodec.RPMessageTypeDataMT, messageRef}
	out = append(out, addr...)
	out = append(out, 0)
	out = append(out, byte(len(tpdu)))
	out = append(out, tpdu...)
	return out
}

func inboundSMSRequestForTest(body []byte, callID string) *sip.Request {
	req := sip.NewRequest(sip.MESSAGE, sip.Uri{Scheme: "sip", User: "001010123456789", Host: "ims.example"})
	req.SetTransport("UDP")
	req.AppendHeader(&sip.FromHeader{Address: sip.Uri{Scheme: "sip", User: "smsc", Host: "ims.example"}})
	req.AppendHeader(&sip.ToHeader{Address: sip.Uri{Scheme: "sip", User: "001010123456789", Host: "ims.example"}})
	callID = strings.TrimSpace(callID)
	if callID == "" {
		callID = "in-call"
	}
	callIDHeader := sip.CallIDHeader(callID)
	req.AppendHeader(&callIDHeader)
	req.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: sip.MESSAGE})
	req.AppendHeader(sip.NewHeader("Content-Type", smsContentType))
	req.SetBody(body)
	return req
}
