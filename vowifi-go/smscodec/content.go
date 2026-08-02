package smscodec

import (
	"encoding/hex"
	"fmt"
	"strings"
)

type ContentKind string

const (
	ContentKindText            ContentKind = "text"
	ContentKindBinary          ContentKind = "binary"
	ContentKindOMACP           ContentKind = "oma_cp"
	ContentKindWAPSI           ContentKind = "wap_si"
	ContentKindWAPSL           ContentKind = "wap_sl"
	ContentKindMMSNotification ContentKind = "mms_notification"
	ContentKindSIMOTA          ContentKind = "sim_ota_23048"
)

type BinaryMetadata struct {
	PID             byte
	DCS             byte
	DestinationPort uint16
	SourcePort      uint16
	PortBits        int
}

type Content struct {
	Kind              ContentKind
	Text              string
	Label             string
	Summary           []string
	Raw               []byte
	Payload           []byte
	ContentType       string
	PossiblyEncrypted bool
	Binary            BinaryMetadata
	OMACP             *OmaCPConfig
}

func NewTextContent(text string) Content {
	return Content{Kind: ContentKindText, Text: strings.ToValidUTF8(text, "")}
}

func (c Content) IsBinary() bool {
	return c.Kind != "" && c.Kind != ContentKindText
}

func (c Content) DisplayText() string {
	if !c.IsBinary() {
		return strings.ToValidUTF8(c.Text, "")
	}

	label := strings.TrimSpace(c.Label)
	if label == "" {
		label = "二进制数据"
	}
	var b strings.Builder
	b.WriteByte('[')
	b.WriteString(label)
	b.WriteString("]\n")
	if c.Binary.PortBits != 0 {
		fmt.Fprintf(&b, "dest_port=%d\n", c.Binary.DestinationPort)
	}
	for _, line := range c.Summary {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	if c.PossiblyEncrypted {
		b.WriteString("security=可能加密\n")
	}
	b.WriteString("raw=")
	b.WriteString(hex.EncodeToString(c.Raw))
	return b.String()
}

func AssembleContents(parts []Content) Content {
	if len(parts) == 0 {
		return NewTextContent("")
	}
	if !parts[0].IsBinary() {
		var b strings.Builder
		for _, part := range parts {
			b.WriteString(part.DisplayText())
		}
		return NewTextContent(b.String())
	}

	metadata := parts[0].Binary
	var raw []byte
	for _, part := range parts {
		if !part.IsBinary() {
			var b strings.Builder
			for _, fallback := range parts {
				b.WriteString(fallback.DisplayText())
			}
			return NewTextContent(b.String())
		}
		if metadata.PortBits == 0 && part.Binary.PortBits != 0 {
			metadata.DestinationPort = part.Binary.DestinationPort
			metadata.SourcePort = part.Binary.SourcePort
			metadata.PortBits = part.Binary.PortBits
		}
		raw = append(raw, part.Raw...)
	}
	return ClassifyBinarySMS(raw, metadata)
}
