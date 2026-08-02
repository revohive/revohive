package smscodec

import (
	"fmt"
	"strings"
)

// wbxml 全局 token 常量
const (
	wbxmlSwitchPage byte = 0x00
	wbxmlEnd        byte = 0x01
	wbxmlStrI       byte = 0x03
	wbxmlLiteral    byte = 0x04
	wbxmlStrT       byte = 0x83
	wbxmlOpaque     byte = 0xC3
)

// wbxml tag token 标志位
const (
	wbxmlHasContent byte = 0x40
	wbxmlHasAttrs   byte = 0x80
)

// wbxmlReader WBXML 字节流读取器
type wbxmlReader struct {
	data     []byte
	pos      int
	strTable []byte // 字符串表
	tagPage  int    // 当前 tag code page
	attrPage int    // 当前 attribute code page
}

func (r *wbxmlReader) remaining() int { return len(r.data) - r.pos }

func (r *wbxmlReader) eof() bool { return r.pos >= len(r.data) }

func (r *wbxmlReader) readByte() (byte, error) {
	if r.eof() {
		return 0, fmt.Errorf("WBXML: 意外的文件结束 (pos=%d)", r.pos)
	}
	b := r.data[r.pos]
	r.pos++
	return b, nil
}

// readMBUint32 读取 WBXML 多字节无符号整数（mb_u_int32）
func (r *wbxmlReader) readMBUint32() (uint32, error) {
	var result uint32
	for i := 0; i < 5; i++ {
		b, err := r.readByte()
		if err != nil {
			return 0, err
		}
		result = (result << 7) | uint32(b&0x7F)
		if b&0x80 == 0 {
			return result, nil
		}
	}
	return 0, fmt.Errorf("WBXML: mb_uint32 编码超长")
}

// readStrI 读取 inline null-terminated 字符串
func (r *wbxmlReader) readStrI() (string, error) {
	start := r.pos
	for r.pos < len(r.data) && r.data[r.pos] != 0x00 {
		r.pos++
	}
	if r.pos >= len(r.data) {
		return string(r.data[start:]), nil // 容错：未找到 null 终止符
	}
	s := string(r.data[start:r.pos])
	r.pos++ // 跳过 null 终止符
	return s, nil
}

// readStrT 从字符串表中按偏移读取字符串
func (r *wbxmlReader) readStrT(offset uint32) string {
	if int(offset) >= len(r.strTable) {
		return ""
	}
	end := int(offset)
	for end < len(r.strTable) && r.strTable[end] != 0x00 {
		end++
	}
	return string(r.strTable[offset:end])
}

// readBytes 读取指定长度的原始字节
func (r *wbxmlReader) readBytes(n int) ([]byte, error) {
	if r.pos+n > len(r.data) {
		return nil, fmt.Errorf("WBXML: 数据不足 (need %d, have %d)", n, r.remaining())
	}
	b := make([]byte, n)
	copy(b, r.data[r.pos:r.pos+n])
	r.pos += n
	return b, nil
}

// decodeWBXML 解码完整的 WBXML 文档为 OMA CP 配置
func decodeWBXML(data []byte) (*OmaCPConfig, error) {
	r := &wbxmlReader{data: data}

	// 1. 读取 WBXML header
	version, err := r.readByte()
	if err != nil {
		return nil, fmt.Errorf("WBXML header 读取失败: %w", err)
	}

	publicID, err := r.readMBUint32()
	if err != nil {
		return nil, fmt.Errorf("WBXML publicID 读取失败: %w", err)
	}
	if publicID != 0x0B {
		return nil, fmt.Errorf("WBXML publicID=0x%X 不是 OMA CP (预期 0x0B)", publicID)
	}

	charset, err := r.readMBUint32()
	if err != nil {
		return nil, fmt.Errorf("WBXML charset 读取失败: %w", err)
	}
	_ = charset

	// 2. 读取字符串表
	strTableLen, err := r.readMBUint32()
	if err != nil {
		return nil, fmt.Errorf("WBXML 字符串表长度读取失败: %w", err)
	}
	if strTableLen > 0 {
		r.strTable, err = r.readBytes(int(strTableLen))
		if err != nil {
			return nil, fmt.Errorf("WBXML 字符串表读取失败: %w", err)
		}
	}

	// 3. 解析 body
	cfg := &OmaCPConfig{
		Version: fmt.Sprintf("%d.%d", (version>>4)+1, version&0x0F),
	}

	for !r.eof() {
		chars, err := r.parseElement()
		if err != nil {
			break // 容错：部分解码也返回结果
		}
		if chars != nil {
			cfg.Characteristics = append(cfg.Characteristics, *chars)
		}
	}

	if len(cfg.Characteristics) == 0 {
		return nil, fmt.Errorf("WBXML 解码未得到任何配置项")
	}

	return cfg, nil
}

// parseElement 解析一个 WBXML 元素（tag + attributes + content）
// 返回 OmaCPCharacteristic（如果是 characteristic 或 parm 元素）
func (r *wbxmlReader) parseElement() (*OmaCPCharacteristic, error) {
	if r.eof() {
		return nil, fmt.Errorf("EOF")
	}

	b, err := r.readByte()
	if err != nil {
		return nil, err
	}

	// 处理全局 token
	switch b {
	case wbxmlSwitchPage:
		page, err := r.readByte()
		if err != nil {
			return nil, err
		}
		r.tagPage = int(page)
		return r.parseElement() // 递归解析下一个元素
	case wbxmlEnd:
		return nil, fmt.Errorf("END") // 信号：当前层级结束
	}

	// 解析 tag token
	hasContent := b&wbxmlHasContent != 0
	hasAttrs := b&wbxmlHasAttrs != 0
	tagID := b & 0x3F

	tagName := resolveTagName(r.tagPage, tagID)

	// 解析 attributes
	attrs := make(map[string]string)
	if hasAttrs {
		r.parseAttributes(attrs)
	}

	// 解析 content
	var children []OmaCPCharacteristic
	var textContent strings.Builder
	if hasContent {
		for !r.eof() {
			peek := r.data[r.pos]
			if peek == wbxmlEnd {
				r.pos++ // 消费 END token
				break
			}
			if peek == wbxmlStrI {
				r.pos++
				s, _ := r.readStrI()
				textContent.WriteString(s)
				continue
			}
			if peek == wbxmlStrT {
				r.pos++
				offset, _ := r.readMBUint32()
				textContent.WriteString(r.readStrT(offset))
				continue
			}
			if peek == wbxmlOpaque {
				r.pos++
				length, _ := r.readMBUint32()
				r.readBytes(int(length)) // 跳过 opaque 数据
				continue
			}
			if peek == wbxmlSwitchPage {
				r.pos++
				page, _ := r.readByte()
				r.tagPage = int(page)
				continue
			}
			// 嵌套元素
			child, err := r.parseElement()
			if err != nil {
				break
			}
			if child != nil {
				children = append(children, *child)
			}
		}
	}

	// 构建返回结构
	switch tagName {
	case "characteristic":
		c := &OmaCPCharacteristic{
			Type:   attrs["type"],
			Params: make(map[string]string),
			Subs:   children,
		}
		// 收集子元素中的 parm 参数
		for i := range children {
			if children[i].Type == "__parm__" {
				for k, v := range children[i].Params {
					c.Params[k] = v
				}
			}
		}
		// 过滤掉已合并的 __parm__ 子元素
		filtered := make([]OmaCPCharacteristic, 0, len(children))
		for _, sub := range children {
			if sub.Type != "__parm__" {
				filtered = append(filtered, sub)
			}
		}
		c.Subs = filtered
		return c, nil

	case "parm":
		name := attrs["name"]
		value := attrs["value"]
		if name == "" && textContent.Len() > 0 {
			name = textContent.String()
		}
		if strings.TrimSpace(name) == "" {
			// 无参数名的 parm 无法稳定映射，直接忽略以避免污染空 key。
			return nil, nil
		}
		return &OmaCPCharacteristic{
			Type:   "__parm__",
			Params: map[string]string{name: value},
		}, nil

	case "wap-provisioningdoc":
		// 顶层文档元素：直接返回子元素
		if len(children) > 0 {
			return &OmaCPCharacteristic{
				Type: "wap-provisioningdoc",
				Subs: children,
			}, nil
		}
		return nil, nil

	default:
		return nil, nil
	}
}

// parseAttributes 解析 WBXML 属性列表，填充到 attrs map 中
func (r *wbxmlReader) parseAttributes(attrs map[string]string) {
	var currentAttrName string
	var currentValue strings.Builder

	flushAttr := func() {
		if currentAttrName != "" {
			attrs[currentAttrName] = strings.TrimSpace(currentValue.String())
		}
		currentAttrName = ""
		currentValue.Reset()
	}

	for !r.eof() {
		b, err := r.readByte()
		if err != nil {
			break
		}

		// END token 结束属性列表
		if b == wbxmlEnd {
			flushAttr()
			return
		}

		// SWITCH_PAGE 切换 attribute code page
		if b == wbxmlSwitchPage {
			page, err := r.readByte()
			if err != nil {
				break
			}
			r.attrPage = int(page)
			continue
		}

		// STR_I inline string → 追加到当前属性值
		if b == wbxmlStrI {
			s, _ := r.readStrI()
			currentValue.WriteString(s)
			continue
		}

		// STR_T string table reference → 追加到当前属性值
		if b == wbxmlStrT {
			offset, _ := r.readMBUint32()
			currentValue.WriteString(r.readStrT(offset))
			continue
		}

		// OPAQUE data → 跳过
		if b == wbxmlOpaque {
			length, _ := r.readMBUint32()
			r.readBytes(int(length))
			continue
		}

		// WBXML attribute value 支持 token 串联；当处于某属性值上下文时，优先解释 ATTRVALUE。
		if currentAttrName != "" {
			if value := resolveAttrValue(r.attrPage, b); value != "" && !strings.HasPrefix(value, "[0x") {
				currentValue.WriteString(value)
				continue
			}
		}

		// 尝试匹配 ATTRSTART（包括 0xA0 以上被复用为 type 属性入口的 token）
		if entryName, entryVal := resolveAttrStart(r.attrPage, b); entryName != "" && !strings.HasPrefix(entryName, "attr_") {
			flushAttr() // 先保存上一个属性
			currentAttrName = entryName
			currentValue.Reset()
			currentValue.WriteString(entryVal)
			continue
		}

		// 尝试解释为 ATTRVALUE（如果 token 存在于 value 映射表中）
		if value := resolveAttrValue(r.attrPage, b); value != "" && !strings.HasPrefix(value, "[0x") {
			currentValue.WriteString(value)
			continue
		}
	}

	flushAttr()
}
