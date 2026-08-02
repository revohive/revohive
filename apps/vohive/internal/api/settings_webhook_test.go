package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/iniwex5/vohive/internal/config"
)

func TestHandleTestWebhookNotificationUsesSelectedEventTemplate(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var received map[string]any
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &received)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	payload := testWebhookRequest{
		Enabled:       true,
		URLs:          []string{target.URL},
		TimeoutMs:     5000,
		RetryMax:      0,
		TemplateEvent: config.WebhookEventSMSReceived,
		Events: map[string]config.WebhookEventConfig{
			config.WebhookEventSMSReceived: {
				Enabled:      false,
				BodyTemplate: `{"event":"{{event}}","sender":"{{from}}","recipient":"{{to}}","content":"{{text}}"}`,
			},
		},
	}
	body, _ := json.Marshal(payload)
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/settings/notifications/webhook/test", bytes.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")

	(&Server{}).handleTestWebhookNotification(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if received["event"] != "webhook_test" || received["sender"] != "+8613800000000" || received["recipient"] != "+8613900000000" {
		t.Fatalf("received=%+v", received)
	}
}

func TestHandleTestWebhookNotificationRejectsInvalidEventTemplate(t *testing.T) {
	gin.SetMode(gin.TestMode)
	payload := testWebhookRequest{
		Enabled:       true,
		URLs:          []string{"https://example.invalid/webhook"},
		TimeoutMs:     5000,
		RetryMax:      0,
		TemplateEvent: config.WebhookEventRaw,
		Events: map[string]config.WebhookEventConfig{
			config.WebhookEventRaw: {Enabled: true, BodyTemplate: `{"text":"{{caller}}"}`},
		},
	}
	body, _ := json.Marshal(payload)
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/settings/notifications/webhook/test", bytes.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")

	(&Server{}).handleTestWebhookNotification(ctx)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestHandleUpdateNotificationSettingsRequiresEnabledWebhookEvent(t *testing.T) {
	gin.SetMode(gin.TestMode)
	payload := map[string]any{
		"webhook": map[string]any{
			"enabled":    true,
			"urls":       []string{"https://example.invalid/webhook"},
			"timeout_ms": 5000,
			"retry_max":  0,
			"events": map[string]any{
				config.WebhookEventRaw: map[string]any{
					"enabled":       false,
					"body_template": config.DefaultWebhookRawTemplate,
				},
			},
		},
	}
	body, _ := json.Marshal(payload)
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPut, "/settings/notifications", bytes.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")

	(&Server{}).handleUpdateNotificationSettings(ctx)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}
