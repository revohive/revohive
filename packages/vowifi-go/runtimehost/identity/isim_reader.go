package identity

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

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
