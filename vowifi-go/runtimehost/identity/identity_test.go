package identity

import (
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type isimIdentityTestModem struct {
	resolvedAID string
	channel     int
	responses   map[string]string

	opened []string
	closed []int
	apdus  []string
}

func (m *isimIdentityTestModem) DeviceID() string { return "wwan0" }

func (m *isimIdentityTestModem) ResolveLogicalChannelAID(app string, fallbackAID string) (string, string, error) {
	if app != "isim" {
		return "", "", fmt.Errorf("unexpected app %q", app)
	}
	if m.resolvedAID == "" {
		return fallbackAID, "test_fallback", nil
	}
	return m.resolvedAID, "test_resolved", nil
}

func (m *isimIdentityTestModem) OpenLogicalChannel(aid string) (int, error) {
	m.opened = append(m.opened, aid)
	if m.channel == 0 {
		m.channel = 7
	}
	return m.channel, nil
}

func (m *isimIdentityTestModem) CloseLogicalChannel(channel int) error {
	m.closed = append(m.closed, channel)
	return nil
}

func (m *isimIdentityTestModem) TransmitAPDU(channel int, hexAPDU string) (string, error) {
	if channel != m.channel {
		return "", fmt.Errorf("channel=%d, want %d", channel, m.channel)
	}
	apdu := strings.ToLower(hexAPDU)
	m.apdus = append(m.apdus, apdu)
	resp, ok := m.responses[apdu]
	if !ok {
		return "", fmt.Errorf("unexpected APDU %s", apdu)
	}
	return resp, nil
}

func TestReadISIMIdentityReadsExpectedEFs(t *testing.T) {
	impi := identityValue("310280233621715@private.att.net")
	domain := identityValue("one.att.net")
	impu1 := identityValue("sip:310280233621715@one.att.net")
	impu2 := identityValue("sip:+13105551212@one.att.net")
	m := &isimIdentityTestModem{
		resolvedAID: "A0000000871004FFFFFFFF",
		channel:     5,
		responses: map[string]string{
			"00a40004026f02": responseHex(fcpTransparent(len(impi)), 0x90, 0x00),
			"00b0000021":     responseHex(impi, 0x90, 0x00),
			"00a40004026f03": responseHex(fcpTransparent(len(domain)), 0x90, 0x00),
			"00b000000d":     responseHex(domain, 0x90, 0x00),
			"00a40004026f04": responseHex(fcpLinearFixed(0x20, 2), 0x90, 0x00),
			"00b2010420":     responseHex(impu1, 0x90, 0x00),
			"00b2020420":     responseHex(impu2, 0x90, 0x00),
		},
	}

	got, err := ReadISIMIdentity(m)
	if err != nil {
		t.Fatalf("ReadISIMIdentity() error = %v", err)
	}
	if got.IMPI != "310280233621715@private.att.net" {
		t.Fatalf("IMPI = %q", got.IMPI)
	}
	if got.Domain != "one.att.net" {
		t.Fatalf("Domain = %q", got.Domain)
	}
	wantIMPU := []string{"sip:310280233621715@one.att.net", "sip:+13105551212@one.att.net"}
	if !reflect.DeepEqual(got.IMPU, wantIMPU) {
		t.Fatalf("IMPU = %#v, want %#v", got.IMPU, wantIMPU)
	}
	if !reflect.DeepEqual(m.opened, []string{"A0000000871004FFFFFFFF"}) {
		t.Fatalf("opened AIDs = %#v", m.opened)
	}
	if !reflect.DeepEqual(m.closed, []int{5}) {
		t.Fatalf("closed channels = %#v", m.closed)
	}
	wantAPDUs := []string{
		"00a40004026f02",
		"00b0000021",
		"00a40004026f03",
		"00b000000d",
		"00a40004026f04",
		"00b2010420",
		"00b2020420",
	}
	if !reflect.DeepEqual(m.apdus, wantAPDUs) {
		t.Fatalf("APDUs = %#v, want %#v", m.apdus, wantAPDUs)
	}
}

func TestReadISIMIdentityFollowsGetResponseAndCorrectLength(t *testing.T) {
	impi := identityValue("impi@ims.example")
	m := &isimIdentityTestModem{
		channel: 3,
		responses: map[string]string{
			"00a40004026f02": responseHex(nil, 0x61, 0x05),
			"00c0000005":     responseHex(fcpTransparent(0x80), 0x90, 0x00),
			"00b0000080":     responseHex(nil, 0x6c, byte(len(impi))),
			"00b0000012":     responseHex(impi, 0x90, 0x00),
			"00a40004026f03": responseHex(nil, 0x6a, 0x82),
			"00a40004026f04": responseHex(nil, 0x6a, 0x82),
		},
	}

	got, err := ReadISIMIdentity(m)
	if err != nil {
		t.Fatalf("ReadISIMIdentity() error = %v", err)
	}
	if got.IMPI != "impi@ims.example" {
		t.Fatalf("IMPI = %q", got.IMPI)
	}
	wantAPDUs := []string{
		"00a40004026f02",
		"00c0000005",
		"00b0000080",
		"00b0000012",
		"00a40004026f03",
		"00a40004026f04",
	}
	if !reflect.DeepEqual(m.apdus, wantAPDUs) {
		t.Fatalf("APDUs = %#v, want %#v", m.apdus, wantAPDUs)
	}
}

func responseHex(data []byte, sw1, sw2 byte) string {
	resp := append(append([]byte(nil), data...), sw1, sw2)
	return hex.EncodeToString(resp)
}

func identityValue(value string) []byte {
	return tlv(0x80, []byte(value))
}

func fcpTransparent(size int) []byte {
	if size <= 0xff {
		return tlv(0x62, tlv(0x80, []byte{byte(size)}))
	}
	return tlv(0x62, tlv(0x80, []byte{byte(size >> 8), byte(size)}))
}

func fcpLinearFixed(recordLen, records int) []byte {
	fileSize := recordLen * records
	fileSizeTLV := tlv(0x80, []byte{byte(fileSize >> 8), byte(fileSize)})
	fileDescriptor := tlv(0x82, []byte{0x42, 0x21, byte(recordLen >> 8), byte(recordLen), byte(records)})
	body := append(fileSizeTLV, fileDescriptor...)
	return tlv(0x62, body)
}

func tlv(tag byte, value []byte) []byte {
	out := []byte{tag}
	switch {
	case len(value) < 0x80:
		out = append(out, byte(len(value)))
	case len(value) <= 0xff:
		out = append(out, 0x81, byte(len(value)))
	default:
		out = append(out, 0x82, byte(len(value)>>8), byte(len(value)))
	}
	return append(out, value...)
}
