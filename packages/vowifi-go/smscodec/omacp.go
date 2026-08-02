package smscodec

import (
	"fmt"
	"strings"
)

const WAPPushPort uint16 = 2948

// OmaCPCharacteristic 表示 OMA CP 配置文档中的一个特征项（如 NAPDEF、APPLICATION 等）
type OmaCPCharacteristic struct {
	Type   string                // 特征类型：NAPDEF, APPLICATION, PXLOGICAL, ACCESS 等
	Params map[string]string     // parm 参数映射：name → value
	Subs   []OmaCPCharacteristic // 嵌套子特征
}

// OmaCPConfig 解码后的完整 OMA CP 配置文档
type OmaCPConfig struct {
	Version         string                // WBXML 版本
	Characteristics []OmaCPCharacteristic // 顶层特征列表
}

// DecodeOmaCPFromTPDU 尝试从 TPDU 用户数据中解码 OMA CP 配置。
// data 是 UDH 已剥离后的用户数据（可能包含 WSP Push header + WBXML body）。
func DecodeOmaCPFromTPDU(data []byte) (*OmaCPConfig, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("OMA CP 数据过短 (%d bytes)", len(data))
	}

	// 尝试多个偏移量定位 WBXML 起始位置
	wbxmlData, err := findWBXMLStart(data)
	if err != nil {
		return nil, err
	}

	return decodeWBXML(wbxmlData)
}

// FormatOmaCPSummary 将解码后的 OMA CP 配置格式化为人类可读摘要
func FormatOmaCPSummary(cfg *OmaCPConfig) string {
	if cfg == nil || len(cfg.Characteristics) == 0 {
		return "(空配置)"
	}
	var sb strings.Builder
	for i, c := range cfg.Characteristics {
		if i > 0 {
			sb.WriteString("\n")
		}
		formatCharacteristic(&sb, &c, 0)
	}
	return sb.String()
}

// findWBXMLStart 在数据中定位 WBXML 文档起始位置。
// 支持以下场景：
//  1. 直接是 WBXML（无 WSP 包装）
//  2. WSP Push header + WBXML
//  3. 扫描已知 WBXML 签名
func findWBXMLStart(data []byte) ([]byte, error) {
	// 场景 1: 直接是 WBXML（版本 0x01-0x03，公共 ID 匹配 OMA CP）
	if isWBXMLHeader(data) {
		return data, nil
	}

	// 场景 2: 跳过 WSP Push header，寻找 WBXML
	// WSP Push 最小格式：[headers_len] [content_type] ... [WBXML]
	// 实网中 WSP 头可能超过 16 字节，需全量扫描后续偏移。
	for offset := 1; offset < len(data); offset++ {
		if isWBXMLHeader(data[offset:]) {
			return data[offset:], nil
		}
	}

	return nil, fmt.Errorf("未找到 WBXML 文档头（可能是加密的 OMA CP 配置短信）")
}

// isWBXMLHeader 检测字节流起始是否为合法的 WBXML 文档头
func isWBXMLHeader(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	version := data[0]
	// WBXML 版本：0x01(1.0), 0x02(1.1), 0x03(1.3)
	if version < 0x01 || version > 0x03 {
		return false
	}
	publicID, next, ok := parseMBUint32At(data, 1)
	if !ok || publicID != 0x0B {
		return false
	}

	// 尝试继续解析 charset 和 strTableLen，避免误把随机数据识别为 WBXML。
	_, next, ok = parseMBUint32At(data, next)
	if !ok {
		return false
	}
	strTableLen, next, ok := parseMBUint32At(data, next)
	if !ok {
		return false
	}
	return uint64(next)+uint64(strTableLen) <= uint64(len(data))
}

// parseMBUint32At 从 data[start:] 解析一个 WBXML mb_u_int32。
func parseMBUint32At(data []byte, start int) (value uint32, next int, ok bool) {
	if start < 0 || start >= len(data) {
		return 0, start, false
	}
	var result uint32
	pos := start
	for i := 0; i < 5; i++ {
		if pos >= len(data) {
			return 0, pos, false
		}
		b := data[pos]
		pos++
		result = (result << 7) | uint32(b&0x7F)
		if b&0x80 == 0 {
			return result, pos, true
		}
	}
	return 0, pos, false
}
