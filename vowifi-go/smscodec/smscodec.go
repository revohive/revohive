// Package smscodec implements the shared 3GPP SMS codec used by every
// transport in VoHive.
package smscodec

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	smspdu "github.com/warthog618/sms"
	"github.com/warthog618/sms/encoding/tpdu"
	"github.com/warthog618/sms/encoding/ucs2"
)

type SMSEncoding string

const (
	SMSEncodingAuto SMSEncoding = "auto"
	SMSEncodingUCS2 SMSEncoding = "ucs2"
)

type SubmitOptions struct {
	Encoding SMSEncoding
}

type ConcatInfo struct {
	IsConcat bool
	Ref      int
	RefBits  int
	Total    int
	Seq      int
}

type DeliverMessage struct {
	Sender    string
	Content   Content
	Timestamp time.Time
	Concat    ConcatInfo
}

type TPStatusClass string

const (
	TPStatusClassSuccess                   TPStatusClass = "success"
	TPStatusClassTemporaryErrorStillTrying TPStatusClass = "temporary-error-still-trying"
	TPStatusClassPermanentError            TPStatusClass = "permanent-error"
	TPStatusClassTemporaryError            TPStatusClass = "temporary-error"
	TPStatusClassReserved                  TPStatusClass = "reserved"
)

type TPStatusInfo struct {
	Code          byte
	Class         TPStatusClass
	DeliveryState string
	Final         bool
	Text          string
}

type StatusReport struct {
	MessageRef    byte
	Recipient     string
	Status        byte
	StatusClass   TPStatusClass
	StatusText    string
	DeliveryState string
	Final         bool
	SentAt        time.Time
	DischargedAt  time.Time
	UserData      []byte
}

func NormalizeSMSEncoding(raw string) (SMSEncoding, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(SMSEncodingAuto):
		return SMSEncodingAuto, nil
	case string(SMSEncodingUCS2):
		return SMSEncodingUCS2, nil
	default:
		return "", fmt.Errorf("unsupported SMS encoding: %s", raw)
	}
}

func DecodeBodyMaybeHex(body []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, errors.New("SMS body empty")
	}
	if len(trimmed) >= 2 && len(trimmed)%2 == 0 && IsHexString(trimmed) {
		decoded, err := hex.DecodeString(trimmed)
		if err != nil {
			return nil, err
		}
		return decoded, nil
	}
	return append([]byte(nil), body...), nil
}

func IsHexString(s string) bool {
	if len(s) < 2 || len(s)%2 != 0 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		case r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}

func IsShortCode(phone string) bool {
	phone = strings.TrimSpace(phone)
	if phone == "" || strings.HasPrefix(phone, "+") {
		return false
	}
	for _, r := range phone {
		if r < '0' || r > '9' {
			return false
		}
	}
	return len(phone) <= 6
}

func MapTPStatus(status byte) TPStatusInfo {
	info := TPStatusInfo{Code: status}
	switch {
	case status < 0x20:
		info.Class = TPStatusClassSuccess
		info.DeliveryState = "acked"
		info.Final = true
		info.Text = tpStatusSuccessText(status)
	case status < 0x40:
		info.Class = TPStatusClassTemporaryErrorStillTrying
		info.DeliveryState = "pending"
		info.Final = false
		info.Text = tpStatusTemporaryStillTryingText(status)
	case status < 0x60:
		info.Class = TPStatusClassPermanentError
		info.DeliveryState = "failed"
		info.Final = true
		info.Text = tpStatusPermanentErrorText(status)
	case status < 0x80:
		info.Class = TPStatusClassTemporaryError
		info.DeliveryState = "failed"
		info.Final = true
		info.Text = tpStatusTemporaryNoMoreAttemptsText(status)
	default:
		info.Class = TPStatusClassReserved
		info.DeliveryState = "failed"
		info.Final = true
		info.Text = "reserved TP-ST status"
	}
	return info
}

func (s TPStatusInfo) ReportText() string {
	if s.DeliveryState == "acked" {
		return ""
	}
	return fmt.Sprintf("SMS status report 0x%02x (%s): %s", s.Code, s.Class, s.Text)
}

func tpStatusSuccessText(status byte) string {
	switch status {
	case 0x00:
		return "short message received by SME"
	case 0x01:
		return "short message forwarded by SC but delivery could not be confirmed"
	case 0x02:
		return "short message replaced by SC"
	}
	if status >= 0x10 {
		return "SC-specific successful transfer status"
	}
	return "reserved successful transfer status"
}

func tpStatusTemporaryStillTryingText(status byte) string {
	switch status {
	case 0x20:
		return "congestion, SC still trying"
	case 0x21:
		return "SME busy, SC still trying"
	case 0x22:
		return "no response from SME, SC still trying"
	case 0x23:
		return "service rejected, SC still trying"
	case 0x24:
		return "quality of service not available, SC still trying"
	case 0x25:
		return "error in SME, SC still trying"
	}
	if status >= 0x30 {
		return "SC-specific temporary error, SC still trying"
	}
	return "reserved temporary error, SC still trying"
}

func tpStatusPermanentErrorText(status byte) string {
	switch status {
	case 0x40:
		return "remote procedure error"
	case 0x41:
		return "incompatible destination"
	case 0x42:
		return "connection rejected by SME"
	case 0x43:
		return "not obtainable"
	case 0x44:
		return "quality of service not available"
	case 0x45:
		return "no interworking available"
	case 0x46:
		return "short message validity period expired"
	case 0x47:
		return "short message deleted by originating SME"
	case 0x48:
		return "short message deleted by SC administration"
	case 0x49:
		return "short message does not exist"
	}
	if status >= 0x50 {
		return "SC-specific permanent error"
	}
	return "reserved permanent error"
}

func tpStatusTemporaryNoMoreAttemptsText(status byte) string {
	switch status {
	case 0x60:
		return "congestion, SC not making any more transfer attempts"
	case 0x61:
		return "SME busy, SC not making any more transfer attempts"
	case 0x62:
		return "no response from SME, SC not making any more transfer attempts"
	case 0x63:
		return "service rejected, SC not making any more transfer attempts"
	case 0x64:
		return "quality of service not available, SC not making any more transfer attempts"
	case 0x65:
		return "error in SME, SC not making any more transfer attempts"
	}
	if status >= 0x70 {
		return "SC-specific temporary error, SC not making any more transfer attempts"
	}
	return "reserved temporary error, SC not making any more transfer attempts"
}

func BuildSubmitTPDUsWithOptions(to, text string, opts SubmitOptions) ([][]byte, []int, error) {
	normalizedTo := strings.TrimSpace(to)
	encoding, err := NormalizeSMSEncoding(string(opts.Encoding))
	if err != nil {
		return nil, nil, err
	}

	msg := []byte(text)
	encoderOptions := []smspdu.EncoderOption{smspdu.To(normalizedTo)}
	if encoding == SMSEncodingUCS2 {
		msg = ucs2.Encode([]rune(text))
		encoderOptions = append(encoderOptions, smspdu.AsUCS2)
	}

	tpdus, err := smspdu.Encode(msg, encoderOptions...)
	if err != nil {
		return nil, nil, err
	}
	if len(tpdus) == 0 {
		return nil, nil, errors.New("TPDU 编码结果为空")
	}

	var out [][]byte
	var lengths []int
	for _, pdu := range tpdus {
		if IsShortCode(normalizedTo) {
			da := pdu.DA
			da.SetTypeOfNumber(tpdu.TonUnknown)
			da.SetNumberingPlan(tpdu.NpISDN)
			pdu.DA = da
		}
		b, err := pdu.MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
		out = append(out, b)
		lengths = append(lengths, len(b))
	}
	return out, lengths, nil
}

func DecodeDeliverTPDU(tpduBytes []byte) (DeliverMessage, error) {
	if trimmed, ok := TrimDeliverTPDUToDeclaredLength(tpduBytes); ok {
		tpduBytes = trimmed
	}
	if normalized, ok := normalizeDeliverTPDUGSM7SpareBits(tpduBytes); ok {
		tpduBytes = normalized
	}
	t, err := smspdu.Unmarshal(tpduBytes)
	if err != nil {
		return DeliverMessage{}, err
	}
	msg, err := smspdu.Decode([]*tpdu.TPDU{t})
	if err != nil {
		return DeliverMessage{}, err
	}
	var concat ConcatInfo
	if t.UDH != nil {
		if segments, seqno, mref, ok := t.UDH.ConcatInfo8(); ok && segments > 1 {
			concat = ConcatInfo{IsConcat: true, Ref: mref, RefBits: 8, Total: segments, Seq: seqno}
		} else if segments, seqno, mref, ok := t.UDH.ConcatInfo16(); ok && segments > 1 {
			concat = ConcatInfo{IsConcat: true, Ref: mref, RefBits: 16, Total: segments, Seq: seqno}
		}
	}
	content := NewTextContent(string(msg))
	if alphabet, alphabetErr := t.DCS.Alphabet(); alphabetErr == nil && alphabet == tpdu.Alpha8Bit {
		content = classifyBinarySMS(t, msg)
	}
	out := DeliverMessage{Content: content, Concat: concat}
	if t.SmsType() == tpdu.SmsDeliver {
		out.Sender = t.OA.Number()
		out.Timestamp = t.SCTS.Time
	}
	return out, nil
}

func DecodeIncomingPDU(raw []byte) (DeliverMessage, error) {
	if len(raw) == 0 {
		return DeliverMessage{}, errors.New("SMS PDU empty")
	}
	candidates := incomingDeliverTPDUCandidates(raw)
	if len(candidates) == 0 {
		return DeliverMessage{}, errors.New("no supported SMS-DELIVER TPDU candidate")
	}
	errs := make([]error, 0, len(candidates))
	for _, candidate := range candidates {
		message, err := DecodeDeliverTPDU(candidate.tpdu)
		if err == nil {
			return message, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", candidate.name, err))
	}
	return DeliverMessage{}, fmt.Errorf("decode incoming SMS PDU: %w", errors.Join(errs...))
}

type incomingDeliverTPDUCandidate struct {
	name string
	tpdu []byte
}

func incomingDeliverTPDUCandidates(raw []byte) []incomingDeliverTPDUCandidate {
	candidates := make([]incomingDeliverTPDUCandidate, 0, 3)
	appendCandidate := func(name string, candidate []byte) {
		if !looksLikeDeliverTPDU(candidate) {
			return
		}
		for _, existing := range candidates {
			if bytes.Equal(existing.tpdu, candidate) {
				return
			}
		}
		candidates = append(candidates, incomingDeliverTPDUCandidate{
			name: name,
			tpdu: append([]byte(nil), candidate...),
		})
	}

	appendCandidate("direct_tpdu", raw)
	if len(raw) > 1 {
		smscLen := int(raw[0])
		if smscLen == 0 {
			appendCandidate("full_pdu_smsc", raw[1:])
		} else if smscLen >= 2 && 1+smscLen < len(raw) && raw[1]&0x80 != 0 {
			appendCandidate("full_pdu_smsc", raw[1+smscLen:])
		}
	}
	if class := ClassifyRPDU(raw); class.Name == "rp-data" {
		if rpData, err := ParseRPDataWithAddresses(raw); err == nil {
			appendCandidate("rp_data", rpData.UserData)
		}
	}
	return candidates
}

func looksLikeDeliverTPDU(tpduBytes []byte) bool {
	return len(tpduBytes) > 0 && tpduBytes[0]&0x03 == 0
}

func ParseStatusReportTPDU(tpduBytes []byte) (StatusReport, error) {
	t, err := smspdu.Unmarshal(tpduBytes, smspdu.AsMT)
	if err != nil {
		return StatusReport{}, err
	}
	if t.SmsType() != tpdu.SmsStatusReport {
		return StatusReport{}, fmt.Errorf("not SMS-STATUS-REPORT: %s", t.SmsType())
	}
	status := MapTPStatus(t.ST)
	return StatusReport{
		MessageRef:    t.MR,
		Recipient:     t.RA.Number(),
		Status:        t.ST,
		StatusClass:   status.Class,
		StatusText:    status.Text,
		DeliveryState: status.DeliveryState,
		Final:         status.Final,
		SentAt:        t.SCTS.Time,
		DischargedAt:  t.DT.Time,
		UserData:      append([]byte(nil), t.UD...),
	}, nil
}
