package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/iniwex5/vohive/internal/config"
	"github.com/iniwex5/vohive/pkg/logger"
)

type webhookEventTemplate struct {
	enabled bool
	body    map[string]any
}

// WebhookChannel 通过 HTTP POST 将通知推送到用户配置的 URL 列表。
// 每个事件都拥有独立的启用状态和 JSON 请求体模板。
type WebhookChannel struct {
	urls     []string
	secret   string
	headers  map[string]string
	events   map[string]webhookEventTemplate
	client   *http.Client
	retryMax int
	handlers map[string]CommandHandler
}

var protectedWebhookHeaders = map[string]struct{}{
	"content-type":       {},
	"x-vohive-signature": {},
}

var webhookPlaceholderPattern = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_]+)\s*\}\}`)

var webhookCommonFields = map[string]struct{}{
	"event":        {},
	"time":         {},
	"device_id":    {},
	"device_name":  {},
	"device_label": {},
	"message":      {},
}

var webhookEventFields = map[string]map[string]struct{}{
	config.WebhookEventSMSReceived: {
		"from": {}, "to": {}, "text": {}, "source": {},
	},
	config.WebhookEventIPRotated: {
		"old_ip": {}, "new_ip": {}, "duration": {},
	},
	config.WebhookEventIncomingCall: {
		"caller": {}, "callee": {},
	},
	config.WebhookEventRaw: {
		"text": {},
	},
}

type SendWithContextResult struct {
	FailedURLs []string
}

func NewWebhookChannel(cfg config.WebhookConfig) (*WebhookChannel, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if len(cfg.URLs) == 0 {
		logger.Warn("Webhook 渠道已启用但未配置 urls，消息不会推送")
	}

	events := cfg.Events
	if events == nil {
		events = config.DefaultWebhookEvents()
	}
	compiled, err := compileWebhookEvents(events)
	if err != nil {
		return nil, err
	}

	timeoutMs := cfg.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	retryMax := cfg.RetryMax
	if retryMax < 0 {
		retryMax = 0
	}

	ch := &WebhookChannel{
		urls:     append([]string(nil), cfg.URLs...),
		secret:   cfg.Secret,
		headers:  sanitizeWebhookHeaders(cfg.Headers),
		events:   compiled,
		retryMax: retryMax,
		handlers: make(map[string]CommandHandler),
		client: &http.Client{
			Timeout: time.Duration(timeoutMs) * time.Millisecond,
		},
	}

	enabledEvents := 0
	for _, event := range compiled {
		if event.enabled {
			enabledEvents++
		}
	}
	logger.Info("Webhook 渠道已创建", "urls", len(cfg.URLs), "enabled_events", enabledEvents, "timeout_ms", timeoutMs, "retry_max", retryMax)
	return ch, nil
}

func (w *WebhookChannel) Name() string { return "webhook" }

func (w *WebhookChannel) Send(text string) error {
	return w.SendWithContext(NotificationContext{
		Event:     config.WebhookEventRaw,
		Text:      text,
		Timestamp: time.Now(),
		Fields:    map[string]string{"text": text},
	})
}

func (w *WebhookChannel) SendWithContext(ctx NotificationContext) error {
	_, err := w.SendWithContextDetailed(ctx)
	return err
}

func (w *WebhookChannel) SendWithContextDetailed(ctx NotificationContext) (SendWithContextResult, error) {
	return w.sendEvent(ctx.Event, ctx, true)
}

// SendTestWithContext 使用指定事件的模板发送测试数据，但不受该事件 enabled 状态限制。
func (w *WebhookChannel) SendTestWithContext(templateEvent string, ctx NotificationContext) (SendWithContextResult, error) {
	return w.sendEvent(templateEvent, ctx, false)
}

func (w *WebhookChannel) sendEvent(templateEvent string, ctx NotificationContext, requireEnabled bool) (SendWithContextResult, error) {
	result := SendWithContextResult{}
	if w == nil || w.client == nil || len(w.urls) == 0 {
		return result, nil
	}

	templateEvent = strings.TrimSpace(templateEvent)
	eventTemplate, ok := w.events[templateEvent]
	if !ok || (requireEnabled && !eventTemplate.enabled) {
		return result, nil
	}
	if strings.TrimSpace(ctx.Text) == "" {
		return result, nil
	}
	if ctx.Timestamp.IsZero() {
		ctx.Timestamp = time.Now()
	}
	if strings.TrimSpace(ctx.Event) == "" {
		ctx.Event = templateEvent
	}

	body, err := renderWebhookBody(eventTemplate.body, webhookTemplateValues(ctx))
	if err != nil {
		return result, fmt.Errorf("渲染 webhook 事件 %s 请求体失败: %w", templateEvent, err)
	}
	signature := w.computeSignature(body)

	var wg sync.WaitGroup
	var mu sync.Mutex
	var lastErr error
	failedURLs := make([]string, 0)
	for _, u := range w.urls {
		wg.Add(1)
		go func(targetURL string) {
			defer wg.Done()
			if err := w.postWithRetry(targetURL, body, signature); err != nil {
				mu.Lock()
				lastErr = fmt.Errorf("%s: %w", targetURL, err)
				failedURLs = append(failedURLs, targetURL)
				mu.Unlock()
				logger.Warn("Webhook 推送失败", "url", targetURL, "event", templateEvent, "err", err)
			}
		}(u)
	}

	wg.Wait()
	result.FailedURLs = failedURLs
	return result, lastErr
}

func webhookTemplateValues(ctx NotificationContext) map[string]string {
	values := map[string]string{
		"event":        strings.TrimSpace(ctx.Event),
		"time":         ctx.Timestamp.In(time.Local).Format(time.RFC3339),
		"device_id":    strings.TrimSpace(ctx.DeviceID),
		"device_name":  strings.TrimSpace(ctx.DeviceName),
		"device_label": ctx.DeviceLabel(),
		"message":      ctx.Text,
	}
	for key, value := range ctx.Fields {
		values[key] = value
	}
	return values
}

// ValidateWebhookEvents 校验事件名称、JSON 模板及事件可用占位符。
func ValidateWebhookEvents(events map[string]config.WebhookEventConfig) error {
	_, err := compileWebhookEvents(events)
	return err
}

func compileWebhookEvents(events map[string]config.WebhookEventConfig) (map[string]webhookEventTemplate, error) {
	compiled := make(map[string]webhookEventTemplate, len(events))
	for eventName, eventConfig := range events {
		eventName = strings.TrimSpace(eventName)
		if _, supported := webhookEventFields[eventName]; !supported {
			return nil, fmt.Errorf("不支持的 webhook event: %s", eventName)
		}
		body, err := parseWebhookBodyTemplate(eventName, eventConfig.BodyTemplate)
		if err != nil {
			return nil, fmt.Errorf("webhook event %s: %w", eventName, err)
		}
		compiled[eventName] = webhookEventTemplate{enabled: eventConfig.Enabled, body: body}
	}
	return compiled, nil
}

func parseWebhookBodyTemplate(eventName, bodyTemplate string) (map[string]any, error) {
	if strings.TrimSpace(bodyTemplate) == "" {
		return nil, fmt.Errorf("body_template 不能为空")
	}
	decoder := json.NewDecoder(strings.NewReader(bodyTemplate))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("body_template 不是合法 JSON: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("body_template 只能包含一个 JSON 值")
		}
		return nil, fmt.Errorf("body_template 末尾包含无效内容: %w", err)
	}
	body, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("body_template 根节点必须是 JSON 对象")
	}
	if err := validateWebhookTemplateValue(eventName, body); err != nil {
		return nil, err
	}
	return body, nil
}

func validateWebhookTemplateValue(eventName string, value any) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if strings.Contains(key, "{{") || strings.Contains(key, "}}") {
				return fmt.Errorf("不支持在 JSON 字段名中使用占位符: %s", key)
			}
			if err := validateWebhookTemplateValue(eventName, child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range typed {
			if err := validateWebhookTemplateValue(eventName, child); err != nil {
				return err
			}
		}
	case string:
		var validationErr error
		withoutTokens := webhookPlaceholderPattern.ReplaceAllStringFunc(typed, func(token string) string {
			matches := webhookPlaceholderPattern.FindStringSubmatch(token)
			field := matches[1]
			if !webhookFieldAllowed(eventName, field) && validationErr == nil {
				validationErr = fmt.Errorf("占位符 {{%s}} 不适用于 event %s", field, eventName)
			}
			return ""
		})
		if validationErr != nil {
			return validationErr
		}
		if strings.Contains(withoutTokens, "{{") || strings.Contains(withoutTokens, "}}") {
			return fmt.Errorf("存在格式错误的占位符: %s", typed)
		}
	}
	return nil
}

func webhookFieldAllowed(eventName, field string) bool {
	if _, ok := webhookCommonFields[field]; ok {
		return true
	}
	_, ok := webhookEventFields[eventName][field]
	return ok
}

func renderWebhookBody(template map[string]any, values map[string]string) ([]byte, error) {
	rendered := renderWebhookValue(template, values)
	body, err := json.Marshal(rendered)
	if err != nil {
		return nil, fmt.Errorf("序列化 JSON 失败: %w", err)
	}
	return body, nil
}

func renderWebhookValue(value any, values map[string]string) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			out[key] = renderWebhookValue(child, values)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = renderWebhookValue(child, values)
		}
		return out
	case string:
		return webhookPlaceholderPattern.ReplaceAllStringFunc(typed, func(token string) string {
			matches := webhookPlaceholderPattern.FindStringSubmatch(token)
			return values[matches[1]]
		})
	default:
		return value
	}
}

func (w *WebhookChannel) RegisterCommand(_ string, _ CommandHandler) {}

func (w *WebhookChannel) Start() error { return nil }

func (w *WebhookChannel) Close() error {
	if w != nil && w.client != nil {
		w.client.CloseIdleConnections()
	}
	return nil
}

func (w *WebhookChannel) postWithRetry(targetURL string, body []byte, signature string) error {
	var lastErr error
	for attempt := 0; attempt <= w.retryMax; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<(attempt-1)) * time.Second
			time.Sleep(backoff)
		}

		statusCode, err := w.doPost(targetURL, body, signature)
		if err != nil {
			lastErr = err
			logger.Debug("Webhook POST 失败，准备重试", "url", targetURL, "attempt", attempt+1, "err", err)
			continue
		}
		if statusCode >= 200 && statusCode < 300 {
			return nil
		}
		if statusCode >= 400 && statusCode < 500 {
			return fmt.Errorf("webhook 返回 %d，不重试", statusCode)
		}
		lastErr = fmt.Errorf("webhook 返回 %d", statusCode)
		logger.Debug("Webhook 返回 5xx，准备重试", "url", targetURL, "attempt", attempt+1, "status", statusCode)
	}
	return fmt.Errorf("webhook 推送失败（已重试 %d 次）: %w", w.retryMax, lastErr)
}

func (w *WebhookChannel) doPost(targetURL string, body []byte, signature string) (int, error) {
	req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("创建 HTTP 请求失败: %w", err)
	}
	for key, value := range w.headers {
		req.Header.Set(key, value)
	}
	req.Header.Set("Content-Type", "application/json")
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "Vohive-Webhook/1.0")
	}
	if signature != "" {
		req.Header.Set("X-Vohive-Signature", signature)
	}

	resp, err := w.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

func sanitizeWebhookHeaders(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if _, protected := protectedWebhookHeaders[strings.ToLower(key)]; protected {
			logger.Warn("Webhook 自定义头与受保护的系统头冲突，已忽略", "header", key)
			continue
		}
		out[key] = value
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (w *WebhookChannel) computeSignature(body []byte) string {
	if w.secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(w.secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}
