package smscodec

import (
	"fmt"
)

// resolveTagName 解析 tag token 为 XML tag 名
func resolveTagName(codePage int, tagID byte) string {
	if names, ok := omaCPTagTable[codePage]; ok {
		if name, ok := names[tagID]; ok {
			return name
		}
	}
	return fmt.Sprintf("tag_0x%02X", tagID)
}

// tag token 映射表（所有 code page）
var omaCPTagTable = map[int]map[byte]string{
	0: {
		0x05: "wap-provisioningdoc",
		0x06: "characteristic",
		0x07: "parm",
	},
	1: {
		0x06: "characteristic",
		0x07: "parm",
	},
}

// attrTokenEntry 属性 token 条目
type attrTokenEntry struct {
	name  string // XML 属性名（如 "name", "value", "type"）
	value string // 属性值或值前缀（空表示需要后续 token 提供值）
}

// resolveAttrStart 解析 ATTRSTART token 为属性名和初始值
func resolveAttrStart(codePage int, token byte) (attrName, attrValue string) {
	var table map[byte]attrTokenEntry
	switch codePage {
	case 0:
		table = omaCPAttrStartPage0
	case 1:
		table = omaCPAttrStartPage1
	}
	if table != nil {
		if entry, ok := table[token]; ok {
			return entry.name, entry.value
		}
	}
	return fmt.Sprintf("attr_0x%02X", token), ""
}

// resolveAttrValue 解析 ATTRVALUE token 为属性值字符串
func resolveAttrValue(codePage int, token byte) string {
	var table map[byte]string
	switch codePage {
	case 0:
		table = omaCPAttrValuePage0
	case 1:
		table = omaCPAttrValuePage1
	}
	if table != nil {
		if v, ok := table[token]; ok {
			return v
		}
	}
	return fmt.Sprintf("[0x%02X]", token)
}

// ATTRSTART tokens (code page 0)
// 参考 OMA-WAP-ProvCont-v1_1 Section 7.1
var omaCPAttrStartPage0 = map[byte]attrTokenEntry{
	// parm 的 name/value 属性
	0x05: {"name", ""},
	0x06: {"value", ""},
	0x07: {"name", "NAME"},
	0x08: {"name", "NAP-ADDRESS"},
	0x09: {"name", "NAP-ADDRTYPE"},
	0x0A: {"name", "CALLTYPE"},
	0x0B: {"name", "VALIDUNTIL"},
	0x0C: {"name", "AUTHTYPE"},
	0x0D: {"name", "AUTHNAME"},
	0x0E: {"name", "AUTHSECRET"},
	0x0F: {"name", "LINGER"},
	0x10: {"name", "BEARER"},
	0x11: {"name", "NAPID"},
	0x12: {"name", "COUNTRY"},
	0x13: {"name", "NETWORK"},
	0x14: {"name", "INTERNET"},
	0x15: {"name", "PROXY-ID"},
	0x16: {"name", "PROXY-PROVIDER-ID"},
	0x17: {"name", "DOMAIN"},
	0x18: {"name", "PROVURL"},
	0x19: {"name", "PXAUTH-TYPE"},
	0x1A: {"name", "PXAUTH-ID"},
	0x1B: {"name", "PXAUTH-PW"},
	0x1C: {"name", "STARTPAGE"},
	0x1D: {"name", "BASAUTH-ID"},
	0x1E: {"name", "BASAUTH-PW"},
	0x1F: {"name", "PUSHENABLED"},
	0x20: {"name", "PXADDR"},
	0x21: {"name", "PXADDRTYPE"},
	0x22: {"name", "TO-NAPID"},
	0x23: {"name", "PORTNBR"},
	0x24: {"name", "SERVICE"},
	0x25: {"name", "LINKSPEED"},
	0x26: {"name", "DNLINKSPEED"},
	0x27: {"name", "LOCAL-ADDR"},
	0x28: {"name", "LOCAL-ADDRTYPE"},
	0x29: {"name", "CONTEXT-ALLOW"},
	0x2A: {"name", "TRUST"},
	0x2B: {"name", "MASTER"},
	0x2C: {"name", "SID"},
	0x2D: {"name", "SOC"},
	0x2E: {"name", "WSP-VERSION"},
	0x2F: {"name", "PHYSICAL-PROXY-ID"},
	0x30: {"name", "CLIENT-ID"},
	0x31: {"name", "DELIVERY-ERR-SDU"},
	0x32: {"name", "DELIVERY-ORDER"},
	0x33: {"name", "TRAFFIC-CLASS"},
	0x34: {"name", "MAX-SDU-SIZE"},
	0x35: {"name", "MAX-BITRATE-UPLINK"},
	0x36: {"name", "MAX-BITRATE-DNLINK"},
	0x37: {"name", "RESIDUAL-BER"},
	0x38: {"name", "SDU-ERROR-RATIO"},
	0x39: {"name", "TRAFFIC-HANDL-PRIO"},
	0x3A: {"name", "TRANSFER-DELAY"},
	0x3B: {"name", "GUARANTEED-BITRATE-UPLINK"},
	0x3C: {"name", "GUARANTEED-BITRATE-DNLINK"},
	0x3D: {"name", "PXADDR-FQDN"},
	0x3E: {"name", "PROXY-PW"},
	0x3F: {"name", "PPGAUTH-TYPE"},
}

// ATTRVALUE tokens (code page 0) — 出现在 value > 0x80 区间或特殊位置
var omaCPAttrValuePage0 = map[byte]string{
	// 地址类型值
	0x45: "IPV4",
	0x46: "IPV6",
	0x47: "E164",
	0x48: "ALPHA",
	0x49: "APN",
	0x4A: "SCODE",
	0x4B: "TETRA-ITSI",
	0x4C: "MAN",
	// 呼叫类型值
	0x50: "ANALOG-MODEM",
	0x51: "V.120",
	0x52: "V.110",
	0x53: "X.31",
	0x54: "BIT-TRANSPARENT",
	0x55: "DIRECT-ASYNCHRONOUS-DATA-SERVICE",
	// 认证类型值
	0x60: "PAP",
	0x61: "CHAP",
	0x62: "HTTP-BASIC",
	0x63: "HTTP-DIGEST",
	0x64: "WTLS-SS",
	0x65: "MD5",
	// 承载类型值
	0x6A: "GSM-USSD",
	0x6B: "GSM-SMS",
	0x6C: "ANSI-136-GUTS",
	0x6D: "IS-95-CDMA-SMS",
	0x6E: "IS-95-CDMA-CSD",
	0x6F: "IS-95-CDMA-PACKET",
	0x70: "ANSI-136-CSD",
	0x71: "ANSI-136-GPRS",
	0x72: "GSM-CSD",
	0x73: "GSM-GPRS",
	0x74: "AMPS-CDPD",
	0x75: "PDC-CSD",
	0x76: "PDC-PACKET",
	0x77: "IDEN-SMS",
	0x78: "IDEN-CSD",
	0x79: "IDEN-PACKET",
	0x7A: "FLEX/REFLEX",
	0x7B: "PHS-SMS",
	0x7C: "PHS-CSD",
	0x7D: "TETRA-SDS",
	0x7E: "TETRA-PACKET",
	0x7F: "ANSI-136-GHOST",
	0x80: "MOBITEX-MPAK",
	0x81: "CDMA2000-1X-SIMPLE-IP",
	0x82: "CDMA2000-1X-MOBILE-IP",
	0x85: "AUTOBAUDING",
	// 服务类型值
	0x8A: "CL-WSP",
	0x8B: "CO-WSP",
	0x8C: "CL-SEC-WSP",
	0x8D: "CO-SEC-WSP",
	0x8E: "CL-SEC-WTA",
	0x8F: "CO-SEC-WTA",
	0x90: "OTA-HTTP-TO",
	0x91: "OTA-HTTP-TLS-TO",
	0x92: "OTA-HTTP-PO",
	0x93: "OTA-HTTP-TLS-PO",
	// characteristic type 值
	0xA0: "PXLOGICAL",
	0xA1: "PXPHYSICAL",
	0xA2: "PORT",
	0xA3: "VALIDITY",
	0xA4: "NAPDEF",
	0xA5: "BOOTSTRAP",
	0xA6: "VENDORCONFIG",
	0xA7: "CLIENTIDENTITY",
	0xA8: "PXAUTHINFO",
	0xA9: "NAPAUTHINFO",
	0xAA: "ACCESS",
}

// ATTRSTART tokens (code page 1)
var omaCPAttrStartPage1 = map[byte]attrTokenEntry{
	0x05: {"name", ""},
	0x06: {"value", ""},
	0x07: {"name", "NAME"},
	0x08: {"name", "INTERNET"},
	0x10: {"name", "STARTPAGE"},
	0x11: {"name", "TO-NAPID"},
	0x12: {"name", "PORTNBR"},
	0x13: {"name", "SERVICE"},
	0x14: {"name", "AACCEPT"},
	0x15: {"name", "AAUTHDATA"},
	0x16: {"name", "AAUTHLEVEL"},
	0x17: {"name", "AAUTHNAME"},
	0x18: {"name", "AAUTHSECRET"},
	0x19: {"name", "AAUTHTYPE"},
	0x1A: {"name", "ADDR"},
	0x1B: {"name", "ADDRTYPE"},
	0x1C: {"name", "APPID"},
	0x1D: {"name", "APROTOCOL"},
	0x1E: {"name", "PROVIDER-ID"},
	0x1F: {"name", "TO-PROXY"},
	0x20: {"name", "URI"},
	0x21: {"name", "RULE"},
}

// ATTRVALUE tokens (code page 1)
var omaCPAttrValuePage1 = map[byte]string{
	0x45: "IPV4",
	0x46: "IPV6",
	0x50: "APSERVICE",
	0x51: "OTA-HTTP-TO",
	0x52: "OTA-HTTP-TLS-TO",
	0x53: "OTA-HTTP-PO",
	0x54: "OTA-HTTP-TLS-PO",
	// 常见 APPID 端口号
	0x55: "25",
	0x56: "143",
	0x57: "993",
	0x58: "110",
	0x59: "995",
	0x5A: "119",
	0x5B: "563",
	0x5C: "209",
	0x60: ",",
	0x61: "HTTP-",
	0x62: "BASIC",
	0x63: "DIGEST",
	// APPID 应用标识
	0x90: "w2",
	0x91: "w4",
	0x92: "w5",
	0x93: "w7",
	// characteristic type 值
	0xA0: "PORT",
	0xA1: "CLIENTIDENTITY",
	0xA2: "APPADDR",
	0xA3: "APPAUTH",
	0xA4: "APPLICATION",
	0xA5: "RESOURCE",
}

// 上面的 ATTRVALUE token 0xA0-0xA5 同时用作 type 属性值，
// 需要特殊处理：当它们出现在 characteristic 的 type 属性上下文中时解析为 type 值。
func init() {
	// 将 code page 0 的 type 值也添加到 attrStart 表（作为 type="VALUE" 的起始 token）
	for token, value := range omaCPAttrValuePage0 {
		if token >= 0xA0 && token <= 0xAA {
			omaCPAttrStartPage0[token] = attrTokenEntry{"type", value}
		}
	}
	// code page 1 同理
	for token, value := range omaCPAttrValuePage1 {
		if token >= 0xA0 && token <= 0xA5 {
			omaCPAttrStartPage1[token] = attrTokenEntry{"type", value}
		}
	}
}

// appIDNames 常见 APPID 的人类可读名称
var appIDNames = map[string]string{
	"w2":              "WAP 浏览器",
	"w4":              "浏览器书签",
	"w5":              "MMS 彩信",
	"w7":              "SyncML DM",
	"25":              "SMTP 邮件",
	"110":             "POP3 邮件",
	"143":             "IMAP4 邮件",
	"ap0004":          "MMS",
	"ap0005":          "SyncML DM",
	"APSERVICE":       "通用应用服务",
	"OTA-HTTP-TO":     "OTA HTTP",
	"OTA-HTTP-TLS-TO": "OTA HTTPS",
}
