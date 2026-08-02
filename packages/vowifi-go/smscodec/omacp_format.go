package smscodec

import (
	"fmt"
	"strings"
)

// formatCharacteristic 递归格式化一个配置特征项
func formatCharacteristic(sb *strings.Builder, c *OmaCPCharacteristic, indent int) {
	prefix := strings.Repeat("  ", indent)

	// 跳过文档根元素，直接输出子元素
	if c.Type == "wap-provisioningdoc" {
		for i, sub := range c.Subs {
			if i > 0 {
				sb.WriteString("\n")
			}
			formatCharacteristic(sb, &sub, indent)
		}
		return
	}

	sb.WriteString(prefix)
	sb.WriteString("📋 ")
	sb.WriteString(c.Type)

	// 为 APPLICATION 类型添加 APPID 说明
	if c.Type == "APPLICATION" {
		if appID, ok := c.Params["APPID"]; ok {
			if name, ok := appIDNames[appID]; ok {
				sb.WriteString(fmt.Sprintf(" (%s)", name))
			}
		}
	}
	sb.WriteString("\n")

	// 输出参数
	for name, value := range c.Params {
		sb.WriteString(prefix)
		sb.WriteString("  ")
		sb.WriteString(name)
		sb.WriteString(": ")
		sb.WriteString(value)
		sb.WriteString("\n")
	}

	// 递归输出子特征
	for _, sub := range c.Subs {
		formatCharacteristic(sb, &sub, indent+1)
	}
}
