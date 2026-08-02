package smscodec

import "github.com/warthog618/sms/encoding/tpdu"

func TrimDeliverTPDUToDeclaredLength(tpduBytes []byte) ([]byte, bool) {
	want, ok := DeliverTPDUDeclaredLength(tpduBytes)
	if !ok || want >= len(tpduBytes) {
		return tpduBytes, false
	}
	return append([]byte(nil), tpduBytes[:want]...), true
}

func DeliverTPDUDeclaredLength(tpduBytes []byte) (int, bool) {
	_, _, udOffset, udOctets, _, ok := deliverTPDULayout(tpduBytes)
	if !ok {
		return 0, false
	}
	want := udOffset + udOctets
	if want > len(tpduBytes) {
		return 0, false
	}
	return want, true
}

func normalizeDeliverTPDUGSM7SpareBits(tpduBytes []byte) ([]byte, bool) {
	_, udl, udOffset, udOctets, alphabet, ok := deliverTPDULayout(tpduBytes)
	if !ok || alphabet != tpdu.Alpha7Bit || udl == 0 || udOctets == 0 {
		return tpduBytes, false
	}
	want := udOffset + udOctets
	if want > len(tpduBytes) {
		return tpduBytes, false
	}
	usedBits := (udl * 7) % 8
	if usedBits == 0 {
		return tpduBytes, false
	}
	mask := byte((1 << usedBits) - 1)
	last := want - 1
	if tpduBytes[last]&^mask == 0 {
		return tpduBytes, false
	}
	out := append([]byte(nil), tpduBytes...)
	out[last] &= mask
	return out, true
}

func deliverTPDULayout(tpduBytes []byte) (dcs byte, udl int, udOffset int, udOctets int, alphabet tpdu.Alphabet, ok bool) {
	if len(tpduBytes) < 1 || tpduBytes[0]&0x03 != 0 {
		return 0, 0, 0, 0, 0, false
	}

	i := 1
	if i+2 > len(tpduBytes) {
		return 0, 0, 0, 0, 0, false
	}
	oaLen := int(tpduBytes[i])
	i += 2
	oaOctets := (oaLen + 1) / 2
	if i+oaOctets > len(tpduBytes) {
		return 0, 0, 0, 0, 0, false
	}
	i += oaOctets

	if i+10 > len(tpduBytes) {
		return 0, 0, 0, 0, 0, false
	}
	dcs = tpduBytes[i+1]
	i += 2 + 7
	udl = int(tpduBytes[i])
	i++

	var err error
	alphabet, err = tpdu.DCS(dcs).Alphabet()
	if err != nil {
		return 0, 0, 0, 0, 0, false
	}
	udOctets = udl
	if alphabet == tpdu.Alpha7Bit {
		udOctets = (udl*7 + 7) / 8
	}
	if i+udOctets > len(tpduBytes) {
		return 0, 0, 0, 0, 0, false
	}
	return dcs, udl, i, udOctets, alphabet, true
}
