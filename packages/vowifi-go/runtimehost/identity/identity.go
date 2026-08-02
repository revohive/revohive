package identity

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iniwex5/vowifi-go/runtimehost/carrier"
)

type IMSIdentitySource string

const (
	IMSIdentitySourceUSIM IMSIdentitySource = "usim"
	IMSIdentitySourceISIM IMSIdentitySource = "isim"
)

type AKAAppPreference string

const (
	AKAAppPreferenceUSIM       AKAAppPreference = "usim"
	AKAAppPreferenceAuto       AKAAppPreference = "auto"
	AKAAppPreferenceISIM       AKAAppPreference = "isim"
	AKAAppPreferenceISIMStrict AKAAppPreference = "isim_strict"
)

type Profile struct {
	IMSI string
	MCC  string
	MNC  string
	IMEI string
	SMSC string
}

type Identity struct {
	IMPI   string
	IMPU   []string
	Domain string
}

type IMSIdentity struct {
	IMPI             string
	IMPU             string
	Domain           string
	RequestedSource  string
	ActualSource     IMSIdentitySource
	AKAAppPreference AKAAppPreference
	Applied          bool
}

type AuthPlan struct {
	AKAAppPreference AKAAppPreference
}

type PreparedSession struct {
	Profile            Profile
	EffectiveCarrier   carrier.EffectiveCarrierConfig
	EPDGSource         string
	EPDGAddr           string
	IdentityIMEISource string
	IMSIdentity        IMSIdentity
	AuthPlan           AuthPlan
	PreparedAt         time.Time
}

type PrepareStartInput struct {
	DeviceID            string
	Profile             Profile
	RuntimeEPDGOverride string
	Access              ModemAccess
}

type IdentityProvider interface {
	GetISIMIdentity() (Identity, error)
}

type AccessCapabilities struct {
	IMSIdentityProvider bool
	LogicalChannel      bool
	APDU                bool
}

type ModemAccess interface {
	IMSIdentityProvider() IdentityProvider
	Capabilities() AccessCapabilities
}

type Modem interface {
	DeviceID() string
	OpenLogicalChannel(aid string) (int, error)
	CloseLogicalChannel(channel int) error
	TransmitAPDU(channel int, hexAPDU string) (string, error)
}

type logicalChannelAIDResolver interface {
	ResolveLogicalChannelAID(app string, fallbackAID string) (aid string, source string, err error)
}

func PrepareStart(in PrepareStartInput) (PreparedSession, error) {
	profile := normalizeProfile(in.Profile)
	cfg := carrier.ResolveEffectiveCarrierConfig(carrier.EffectiveCarrierConfigInput{MCC: profile.MCC, MNC: profile.MNC})
	prepared := PreparedSession{
		Profile:            profile,
		EffectiveCarrier:   cfg,
		IdentityIMEISource: "profile",
		PreparedAt:         time.Now(),
	}

	if override := strings.TrimSpace(in.RuntimeEPDGOverride); override != "" {
		prepared.EPDGAddr = override
		prepared.EPDGSource = "redirect"
	} else if cfg.CustomEPDG != "" {
		prepared.EPDGAddr = cfg.CustomEPDG
		prepared.EPDGSource = "preset"
	} else if profile.MCC != "" && profile.MNC != "" {
		prepared.EPDGAddr = fmt.Sprintf("epdg.epc.mnc%03s.mcc%03s.pub.3gppnetwork.org", numericWidth(profile.MNC, 3), numericWidth(profile.MCC, 3))
		prepared.EPDGSource = "standard"
	}

	domain := cfg.IMSDomain
	if domain == "" && profile.MCC != "" && profile.MNC != "" {
		domain = fmt.Sprintf("ims.mnc%03s.mcc%03s.3gppnetwork.org", numericWidth(profile.MNC, 3), numericWidth(profile.MCC, 3))
	}

	requested := strings.TrimSpace(cfg.IMSIdentitySource)
	if requested == "" {
		requested = string(IMSIdentitySourceUSIM)
	}

	if requested == string(IMSIdentitySourceISIM) {
		id, err := readISIMFromAccess(in.Access)
		if err != nil {
			return PreparedSession{}, err
		}
		if err := validateISIMIdentity(id); err != nil {
			return PreparedSession{}, err
		}
		prepared.IMSIdentity = IMSIdentity{
			IMPI:             strings.TrimSpace(id.IMPI),
			IMPU:             strings.TrimSpace(id.IMPU[0]),
			Domain:           strings.TrimSpace(id.Domain),
			RequestedSource:  requested,
			ActualSource:     IMSIdentitySourceISIM,
			AKAAppPreference: AKAAppPreferenceISIMStrict,
			Applied:          true,
		}
		prepared.AuthPlan.AKAAppPreference = AKAAppPreferenceISIMStrict
		return prepared, nil
	}

	prepared.IMSIdentity = IMSIdentity{
		IMPI:             defaultIMPI(profile, domain),
		IMPU:             defaultIMPU(profile, domain),
		Domain:           domain,
		RequestedSource:  requested,
		ActualSource:     IMSIdentitySourceUSIM,
		AKAAppPreference: AKAAppPreferenceUSIM,
		Applied:          true,
	}
	prepared.AuthPlan.AKAAppPreference = AKAAppPreferenceUSIM
	return prepared, nil
}

func ReadISIMIdentity(m Modem) (Identity, error) {
	if m == nil {
		return Identity{}, errors.New("ISIM APDU transport unavailable")
	}
	const isimAID = "A0000000871004"
	aid := isimAID
	if resolver, ok := m.(logicalChannelAIDResolver); ok {
		if resolved, _, err := resolver.ResolveLogicalChannelAID("isim", isimAID); err == nil {
			// Trust the resolved AID only if it is (an uppercased) ISIM AID,
			// i.e. it carries the canonical A0000000871004 prefix; otherwise
			// fall back to the canonical AID. Mirrors the reference binary.
			if candidate := strings.ToUpper(strings.TrimSpace(resolved)); strings.HasPrefix(candidate, isimAID) {
				aid = candidate
			}
		}
	}
	channel, err := m.OpenLogicalChannel(aid)
	if err != nil {
		return Identity{}, fmt.Errorf("open ISIM logical channel: %w", err)
	}
	defer func() {
		_ = m.CloseLogicalChannel(channel)
	}()

	var id Identity
	if data, err := readTransparentEF(m, channel, 0x6F02, 0x80); err == nil {
		if values := decodeIdentityValues(data); len(values) > 0 {
			id.IMPI = values[0]
		}
	}
	if data, err := readTransparentEF(m, channel, 0x6F03, 0x80); err == nil {
		if values := decodeIdentityValues(data); len(values) > 0 {
			id.Domain = values[0]
		}
	}
	if records, err := readLinearFixedRecords(m, channel, 0x6F04, 0x80, 16); err == nil {
		for _, record := range records {
			for _, value := range decodeIdentityValues(record) {
				id.IMPU = appendUniqueString(id.IMPU, value)
			}
		}
	}
	if strings.TrimSpace(id.IMPI) == "" && strings.TrimSpace(id.Domain) == "" && len(id.IMPU) == 0 {
		return Identity{}, errors.New("ISIM 身份不完整: identity not found")
	}
	return id, nil
}

func readISIMFromAccess(access ModemAccess) (Identity, error) {
	if access == nil {
		return Identity{}, errors.New("ISIM 身份不完整: access unavailable")
	}
	provider := access.IMSIdentityProvider()
	if provider == nil {
		return Identity{}, errors.New("ISIM 身份不完整: provider unavailable")
	}
	return provider.GetISIMIdentity()
}

func validateISIMIdentity(id Identity) error {
	if strings.TrimSpace(id.IMPI) == "" || len(id.IMPU) == 0 || strings.TrimSpace(id.IMPU[0]) == "" || strings.TrimSpace(id.Domain) == "" {
		return errors.New("ISIM 身份不完整")
	}
	return nil
}

func normalizeProfile(p Profile) Profile {
	p.IMSI = strings.TrimSpace(p.IMSI)
	p.MCC = onlyDigits(p.MCC)
	p.MNC = onlyDigits(p.MNC)
	p.IMEI = strings.TrimSpace(p.IMEI)
	p.SMSC = strings.TrimSpace(p.SMSC)
	if p.MCC == "" && len(p.IMSI) >= 3 {
		p.MCC = p.IMSI[:3]
	}
	if p.MNC == "" && len(p.IMSI) >= 6 {
		p.MNC = p.IMSI[3:6]
	}
	return p
}

func NormalizeProfile(p Profile) Profile {
	return normalizeProfile(p)
}

func onlyDigits(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func numericWidth(s string, width int) string {
	s = onlyDigits(s)
	if len(s) >= width {
		return s
	}
	return strings.Repeat("0", width-len(s)) + s
}

func defaultIMPI(profile Profile, domain string) string {
	if profile.IMSI == "" || domain == "" {
		return ""
	}
	return profile.IMSI + "@" + domain
}

func defaultIMPU(profile Profile, domain string) string {
	if profile.IMSI == "" || domain == "" {
		return ""
	}
	return "sip:" + profile.IMSI + "@" + domain
}

func readTransparentEF(m Modem, channel int, fileID uint16, maxLen int) ([]byte, error) {
	if maxLen <= 0 || maxLen > 0xff {
		maxLen = 0xff
	}
	selectAPDU := []byte{0x00, 0xA4, 0x00, 0x04, 0x02, byte(fileID >> 8), byte(fileID)}
	resp, err := transmitLogicalWithFollowUp(m, channel, selectAPDU, 3)
	if err != nil {
		return nil, err
	}
	fcp, err := extractSuccessData(resp)
	if err != nil {
		return nil, err
	}
	size := parseTransparentFileSizeFromFCP(fcp)
	le := maxLen
	if size > 0 && size < le {
		le = size
	}
	if le <= 0 {
		le = maxLen
	}
	resp, err = transmitLogicalWithFollowUp(m, channel, []byte{0x00, 0xB0, 0x00, 0x00, byte(le)}, 3)
	if err != nil {
		return nil, err
	}
	return extractSuccessData(resp)
}

func readLinearFixedRecords(m Modem, channel int, fileID uint16, maxRecordLen, maxRecords int) ([][]byte, error) {
	if maxRecordLen <= 0 || maxRecordLen > 0xff {
		maxRecordLen = 0xff
	}
	if maxRecords <= 0 {
		maxRecords = 16
	}
	selectAPDU := []byte{0x00, 0xA4, 0x00, 0x04, 0x02, byte(fileID >> 8), byte(fileID)}
	resp, err := transmitLogicalWithFollowUp(m, channel, selectAPDU, 3)
	if err != nil {
		return nil, err
	}
	fcp, err := extractSuccessData(resp)
	if err != nil {
		return nil, err
	}
	recordLen, records := parseLinearFixedMetaFromFCP(fcp)
	if recordLen <= 0 || recordLen > maxRecordLen {
		recordLen = maxRecordLen
	}
	if records <= 0 || records > maxRecords {
		records = maxRecords
	}

	out := make([][]byte, 0, records)
	for record := 1; record <= records; record++ {
		apdu := []byte{0x00, 0xB2, byte(record), 0x04, byte(recordLen)}
		resp, err := transmitLogicalWithFollowUp(m, channel, apdu, 3)
		if err != nil {
			continue
		}
		if isRecordMissing(resp) {
			break
		}
		data, err := extractSuccessData(resp)
		if err != nil {
			continue
		}
		if len(data) > 0 {
			out = append(out, data)
		}
	}
	return out, nil
}

func transmitLogicalWithFollowUp(m Modem, channel int, apdu []byte, followUps int) ([]byte, error) {
	resp, err := transmitHex(m, channel, apdu)
	if err != nil {
		return nil, err
	}
	for followUps > 0 && len(resp) >= 2 {
		sw1, sw2 := resp[len(resp)-2], resp[len(resp)-1]
		switch sw1 {
		case 0x6C:
			if len(apdu) == 0 {
				return resp, nil
			}
			next := append([]byte(nil), apdu...)
			next[len(next)-1] = sw2
			resp, err = transmitHex(m, channel, next)
		case 0x61:
			resp, err = transmitHex(m, channel, []byte{0x00, 0xC0, 0x00, 0x00, sw2})
		default:
			return resp, nil
		}
		if err != nil {
			return nil, err
		}
		followUps--
	}
	return resp, nil
}

func transmitHex(m Modem, channel int, apdu []byte) ([]byte, error) {
	respHex, err := m.TransmitAPDU(channel, strings.ToUpper(hex.EncodeToString(apdu)))
	if err != nil {
		return nil, err
	}
	respHex = strings.TrimSpace(respHex)
	if len(respHex)%2 != 0 {
		return nil, fmt.Errorf("APDU HEX response has odd length")
	}
	resp, err := hex.DecodeString(respHex)
	if err != nil {
		return nil, fmt.Errorf("APDU HEX decode: %w", err)
	}
	if len(resp) < 2 {
		return nil, fmt.Errorf("APDU response too short")
	}
	return resp, nil
}

func extractSuccessData(resp []byte) ([]byte, error) {
	if len(resp) < 2 {
		return nil, fmt.Errorf("APDU response too short")
	}
	sw1, sw2 := resp[len(resp)-2], resp[len(resp)-1]
	if sw1 == 0x90 && sw2 == 0x00 || sw1 == 0x62 || sw1 == 0x63 {
		return append([]byte(nil), resp[:len(resp)-2]...), nil
	}
	return nil, fmt.Errorf("APDU SW=%02X%02X", sw1, sw2)
}

func isRecordMissing(resp []byte) bool {
	if len(resp) < 2 {
		return false
	}
	sw1, sw2 := resp[len(resp)-2], resp[len(resp)-1]
	return sw1 == 0x6A && (sw2 == 0x82 || sw2 == 0x83)
}

func parseTransparentFileSizeFromFCP(fcp []byte) int {
	for _, v := range collectTLVValues(fcp, 0x80) {
		if n := bigEndianInt(v); n > 0 {
			return n
		}
	}
	return 0
}

func parseLinearFixedMetaFromFCP(fcp []byte) (recordLen int, records int) {
	fileSize := parseTransparentFileSizeFromFCP(fcp)
	for _, v := range collectTLVValues(fcp, 0x82) {
		switch {
		case len(v) >= 5:
			recordLen = int(v[2])<<8 | int(v[3])
			records = int(v[4])
		case len(v) >= 4:
			recordLen = int(v[2])<<8 | int(v[3])
		case len(v) >= 2:
			recordLen = int(v[len(v)-1])
		}
		if recordLen > 0 {
			break
		}
	}
	if records <= 0 && fileSize > 0 && recordLen > 0 {
		records = fileSize / recordLen
	}
	return recordLen, records
}

func collectTLVValues(data []byte, wantTags ...byte) [][]byte {
	want := make(map[byte]struct{}, len(wantTags))
	for _, tag := range wantTags {
		want[tag] = struct{}{}
	}
	var out [][]byte
	var walk func([]byte)
	walk = func(buf []byte) {
		for len(buf) >= 2 {
			tag, rest, ok := readTLVTag(buf)
			if !ok {
				return
			}
			length, rest, ok := readTLVLength(rest)
			if !ok || length > len(rest) {
				return
			}
			value := rest[:length]
			buf = rest[length:]
			if _, ok := want[tag[len(tag)-1]]; ok {
				out = append(out, append([]byte(nil), value...))
			}
			if tag[0]&0x20 != 0 || tag[0] == 0x62 {
				walk(value)
			}
		}
	}
	walk(data)
	return out
}

func readTLVTag(buf []byte) ([]byte, []byte, bool) {
	if len(buf) == 0 {
		return nil, nil, false
	}
	tag := []byte{buf[0]}
	buf = buf[1:]
	if tag[0]&0x1F == 0x1F {
		for len(buf) > 0 {
			b := buf[0]
			tag = append(tag, b)
			buf = buf[1:]
			if b&0x80 == 0 {
				break
			}
		}
	}
	return tag, buf, true
}

func readTLVLength(buf []byte) (int, []byte, bool) {
	if len(buf) == 0 {
		return 0, nil, false
	}
	first := buf[0]
	buf = buf[1:]
	if first&0x80 == 0 {
		return int(first), buf, true
	}
	count := int(first & 0x7F)
	if count == 0 || count > 4 || len(buf) < count {
		return 0, nil, false
	}
	length := 0
	for i := 0; i < count; i++ {
		length = length<<8 | int(buf[i])
	}
	return length, buf[count:], true
}

func decodeIdentityValues(data []byte) []string {
	values := collectTLVValues(data, 0x80)
	if len(values) == 0 {
		values = [][]byte{data}
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if s := normalizeIdentityString(value); s != "" {
			out = appendUniqueString(out, s)
		}
	}
	return out
}

func normalizeIdentityString(value []byte) string {
	start, end := 0, len(value)
	for start < end && (value[start] == 0x00 || value[start] == 0xff || value[start] <= 0x20) {
		start++
	}
	for end > start && (value[end-1] == 0x00 || value[end-1] == 0xff || value[end-1] <= 0x20) {
		end--
	}
	if start >= end {
		return ""
	}
	clean := make([]byte, 0, end-start)
	for _, b := range value[start:end] {
		if b >= 0x20 && b != 0x7f {
			clean = append(clean, b)
		}
	}
	return strings.TrimSpace(string(clean))
}

func appendUniqueString(list []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return list
	}
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

func bigEndianInt(v []byte) int {
	n := 0
	for _, b := range v {
		n = n<<8 | int(b)
	}
	return n
}
