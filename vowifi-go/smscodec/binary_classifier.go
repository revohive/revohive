package smscodec

import (
	"fmt"
	"strings"

	"github.com/warthog618/sms/encoding/tpdu"
)

// udhPorts 统一承载 UDH 端口寻址解析结果。
// 16-bit (IEI 0x05) 和 8-bit (IEI 0x04) 可能同时存在，优先使用 16-bit。
type udhPorts struct {
	DestPort16 uint16
	SrcPort16  uint16
	Has16Bit   bool

	DestPort8 uint8
	SrcPort8  uint8
	Has8Bit   bool
}

func (p udhPorts) preferredDestPort() (uint16, bool) {
	if p.Has16Bit {
		return p.DestPort16, true
	}
	if p.Has8Bit {
		return uint16(p.DestPort8), true
	}
	return 0, false
}

func (p udhPorts) metadata(pid, dcs byte) BinaryMetadata {
	metadata := BinaryMetadata{PID: pid, DCS: dcs}
	if p.Has16Bit {
		metadata.DestinationPort = p.DestPort16
		metadata.SourcePort = p.SrcPort16
		metadata.PortBits = 16
	} else if p.Has8Bit {
		metadata.DestinationPort = uint16(p.DestPort8)
		metadata.SourcePort = uint16(p.SrcPort8)
		metadata.PortBits = 8
	}
	return metadata
}

func parseUDHPorts(udh tpdu.UserDataHeader) udhPorts {
	out := udhPorts{}
	for _, ie := range udh {
		switch ie.ID {
		case 0x05: // 16-bit application port addressing
			if len(ie.Data) >= 4 {
				out.DestPort16 = uint16(ie.Data[0])<<8 | uint16(ie.Data[1])
				out.SrcPort16 = uint16(ie.Data[2])<<8 | uint16(ie.Data[3])
				out.Has16Bit = true
			}
		case 0x04: // 8-bit application port addressing
			if len(ie.Data) >= 2 {
				out.DestPort8 = ie.Data[0]
				out.SrcPort8 = ie.Data[1]
				out.Has8Bit = true
			}
		}
	}
	return out
}

func classifyBinarySMS(t *tpdu.TPDU, msg []byte) Content {
	return ClassifyBinarySMS(msg, parseUDHPorts(t.UDH).metadata(byte(t.PID), byte(t.DCS)))
}

func ClassifyBinarySMS(msg []byte, metadata BinaryMetadata) Content {
	c := Content{
		Kind:    ContentKindBinary,
		Label:   "二进制数据",
		Raw:     append([]byte(nil), msg...),
		Payload: append([]byte(nil), msg...),
		Binary:  metadata,
	}

	wsp := parseWSPPush(msg)
	if wsp.Ok {
		c.Payload = append([]byte(nil), wsp.Body...)
		c.ContentType = wsp.ContentType
		if c.ContentType != "" {
			c.Summary = append(c.Summary, "content_type="+c.ContentType)
		}
		c.Summary = append(c.Summary, fmt.Sprintf("wsp_tid=0x%02x pdu=0x%02x", wsp.TransactionID, wsp.PDUType))
	}

	// Port 2948 identifies WAP Push, not OMA CP by itself. Classify OMA CP
	// only when its content type or WBXML public ID provides protocol evidence.
	if isLikelyOMAContentType(c.ContentType) || isLikelyOMAWBXML(c.Payload) {
		c.Kind = ContentKindOMACP
		c.Label = "OMA CP 运营商配置短信"
		if cfg, err := DecodeOmaCPFromTPDU(c.Payload); err == nil {
			c.OMACP = cfg
			summary := strings.Split(strings.TrimSpace(FormatOmaCPSummary(cfg)), "\n")
			c.Summary = append(c.Summary, summary...)
		} else {
			c.PossiblyEncrypted = true
			c.Summary = append(c.Summary, "wbxml_decode=failed (可能加密/非明文)")
		}
		return c
	}

	// WAP SI / SL
	if isLikelySIContentType(c.ContentType) || isLikelySIWBXML(c.Payload) {
		c.Kind = ContentKindWAPSI
		c.Label = "WAP SI Push"
		addSISLHints(&c, c.Payload)
		return c
	}
	if isLikelySLContentType(c.ContentType) || isLikelySLWBXML(c.Payload) {
		c.Kind = ContentKindWAPSL
		c.Label = "WAP SL Push"
		addSISLHints(&c, c.Payload)
		return c
	}

	// MMS Notification
	if isLikelyMMSContentType(c.ContentType) || isLikelyMMSNotification(c.Payload) {
		c.Kind = ContentKindMMSNotification
		c.Label = "MMS Notification"
		addMMSHints(&c, c.Payload)
		return c
	}

	// SIM OTA (23.048) 分类识别（不解密）
	if isLikelySIMOTA(metadata, c.Payload, c.ContentType) {
		c.Kind = ContentKindSIMOTA
		c.Label = "SIM OTA 23.048"
		if spi, kic, kid, ok := tryParseSIMOTAHeader(c.Payload); ok {
			c.Summary = append(c.Summary,
				fmt.Sprintf("spi=0x%04x kic=0x%02x kid=0x%02x", spi, kic, kid))
		}
		c.PossiblyEncrypted = true
		c.Summary = append(c.Summary, "decrypt=not_attempted")
		return c
	}

	return c
}

type wspPush struct {
	Ok            bool
	TransactionID byte
	PDUType       byte
	ContentType   string
	Body          []byte
}

func parseWSPPush(data []byte) wspPush {
	// 简化实现：按最常见 Push 结构解析
	// [TID][PDU Type][HeadersLen][Headers...][Body...]
	if len(data) < 4 {
		return wspPush{}
	}
	tid := data[0]
	pduType := data[1]
	if pduType != 0x06 && pduType != 0x07 {
		return wspPush{}
	}
	headersLen := int(data[2])
	if headersLen < 0 || 3+headersLen > len(data) {
		return wspPush{}
	}
	headers := data[3 : 3+headersLen]
	body := data[3+headersLen:]
	ct := parseWSPContentType(headers)
	return wspPush{
		Ok:            true,
		TransactionID: tid,
		PDUType:       pduType,
		ContentType:   ct,
		Body:          body,
	}
}

func parseWSPContentType(headers []byte) string {
	if len(headers) == 0 {
		return ""
	}

	// 常见短整型编码：bit7=1，value=低7位
	if headers[0]&0x80 != 0 {
		return mapWSPContentTypeToken(headers[0] & 0x7F)
	}

	// 文本字符串 content-type（null 结尾）
	if isLikelyASCII(headers[0]) {
		ct := readCString(headers)
		return normalizeContentType(ct)
	}

	// Value-length + media-type
	// 这里仅做轻量容错解析，避免误判。
	valueLen := int(headers[0])
	if valueLen > 0 && 1+valueLen <= len(headers) {
		v := headers[1 : 1+valueLen]
		if len(v) > 0 && v[0]&0x80 != 0 {
			return mapWSPContentTypeToken(v[0] & 0x7F)
		}
		return normalizeContentType(readCString(v))
	}

	return ""
}

func mapWSPContentTypeToken(tok byte) string {
	switch tok {
	case 0x2e:
		return "application/vnd.wap.sic"
	case 0x30:
		return "application/vnd.wap.connectivity-wbxml"
	case 0x31:
		return "application/vnd.wap.slc"
	case 0x3e:
		return "application/vnd.wap.mms-message"
	default:
		return fmt.Sprintf("token:0x%02x", tok)
	}
}

func readCString(b []byte) string {
	n := 0
	for n < len(b) && b[n] != 0x00 {
		n++
	}
	return string(b[:n])
}

func normalizeContentType(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func isLikelyASCII(b byte) bool {
	return b >= 0x20 && b <= 0x7e
}

func isLikelyOMAContentType(ct string) bool {
	return ct == "application/vnd.wap.connectivity-wbxml"
}

func isLikelySIContentType(ct string) bool {
	return ct == "application/vnd.wap.sic" || ct == "application/vnd.wap.si"
}

func isLikelySLContentType(ct string) bool {
	return ct == "application/vnd.wap.slc" || ct == "application/vnd.wap.sl"
}

func isLikelyMMSContentType(ct string) bool {
	return ct == "application/vnd.wap.mms-message"
}

func isLikelyOMAWBXML(data []byte) bool {
	pid, ok := wbxmlPublicID(data)
	return ok && pid == 0x0b
}

func wbxmlPublicID(data []byte) (uint32, bool) {
	if len(data) < 3 {
		return 0, false
	}
	if data[0] < 0x01 || data[0] > 0x03 {
		return 0, false
	}
	pid, _, ok := parseMBUint32At(data, 1)
	return pid, ok
}

func isLikelySIWBXML(data []byte) bool {
	pid, ok := wbxmlPublicID(data)
	// 常见 SI public id
	return ok && (pid == 0x05 || pid == 0x06)
}

func isLikelySLWBXML(data []byte) bool {
	pid, ok := wbxmlPublicID(data)
	// 常见 SL public id
	return ok && (pid == 0x06 || pid == 0x07)
}

func addSISLHints(c *Content, payload []byte) {
	if u := extractURL(payload); u != "" {
		c.Summary = append(c.Summary, "url="+u)
	}
	if hint := extractPrintableHint(payload, 80); hint != "" {
		c.Summary = append(c.Summary, "hint="+hint)
	}
}

func extractURL(data []byte) string {
	s := string(data)
	for _, prefix := range []string{"https://", "http://"} {
		i := strings.Index(s, prefix)
		if i < 0 {
			continue
		}
		j := i
		for j < len(s) {
			ch := s[j]
			if ch == 0 || ch == ' ' || ch == '\r' || ch == '\n' || ch == '"' || ch == '\'' || ch == '<' || ch == '>' {
				break
			}
			j++
		}
		return s[i:j]
	}
	return ""
}

func extractPrintableHint(data []byte, max int) string {
	var sb strings.Builder
	for _, b := range data {
		if (b >= 0x20 && b <= 0x7e) || b == '\n' || b == '\r' || b == '\t' {
			sb.WriteByte(b)
		}
		if sb.Len() >= max {
			break
		}
	}
	return strings.TrimSpace(sb.String())
}

func isLikelyMMSNotification(payload []byte) bool {
	// X-Mms-Message-Type (0x8C) == m-notification-ind (0x82)
	for i := 0; i+1 < len(payload); i++ {
		if payload[i] == 0x8C && payload[i+1] == 0x82 {
			return true
		}
	}
	return false
}

func addMMSHints(c *Content, payload []byte) {
	if txid := extractTaggedCString(payload, 0x98); txid != "" {
		c.Summary = append(c.Summary, "x_mms_transaction_id="+txid)
	}
	if loc := extractTaggedCString(payload, 0x83); loc != "" {
		c.Summary = append(c.Summary, "content_location="+loc)
	}
	if size, ok := extractTaggedUint(payload, 0x8e); ok {
		c.Summary = append(c.Summary, fmt.Sprintf("message_size=%d", size))
	}
	if u := extractURL(payload); u != "" {
		c.Summary = append(c.Summary, "url="+u)
	}
}

func extractTaggedCString(data []byte, tag byte) string {
	for i := 0; i+1 < len(data); i++ {
		if data[i] != tag {
			continue
		}
		v := readCString(data[i+1:])
		if v != "" {
			return v
		}
	}
	return ""
}

func extractTaggedUint(data []byte, tag byte) (uint32, bool) {
	for i := 0; i+1 < len(data); i++ {
		if data[i] != tag {
			continue
		}
		v, _, ok := parseMBUint32At(data, i+1)
		if ok {
			return v, true
		}
	}
	return 0, false
}

func isLikelySIMOTA(metadata BinaryMetadata, payload []byte, ct string) bool {
	// 不把已识别的 WAP Push 家族误判成 SIM OTA
	if ct != "" {
		if isLikelyOMAContentType(ct) || isLikelySIContentType(ct) || isLikelySLContentType(ct) || isLikelyMMSContentType(ct) {
			return false
		}
	}
	if metadata.PortBits != 0 && metadata.DestinationPort == WAPPushPort {
		return false
	}

	// SMS-PP 下载常见 PID=0x7F；DCS class2 也常见于 SIM 下载。
	if metadata.PID == 0x7f {
		return true
	}
	if isLikelyClass2(metadata.DCS) {
		_, _, _, ok := tryParseSIMOTAHeader(payload)
		if ok {
			return true
		}
	}
	return false
}

func isLikelyClass2(dcs byte) bool {
	// 轻量判定：当 DCS 指示消息类且 class==2
	// 对常见一般数据编码组生效，避免引入复杂 DCS 全解析。
	if dcs&0x10 == 0 {
		return false
	}
	return dcs&0x03 == 0x02
}

// tryParseSIMOTAHeader 尝试解析 23.048 可见安全头字段（仅分类用途）。
func tryParseSIMOTAHeader(payload []byte) (spi uint16, kic byte, kid byte, ok bool) {
	if len(payload) < 6 {
		return 0, 0, 0, false
	}
	// 常见首字节 CPL、次字节 CHL。CHL 至少应覆盖 SPI/KIC/KID。
	chl := int(payload[1])
	if chl < 5 || 2+chl > len(payload) {
		return 0, 0, 0, false
	}
	spi = uint16(payload[2])<<8 | uint16(payload[3])
	kic = payload[4]
	kid = payload[5]
	return spi, kic, kid, true
}
