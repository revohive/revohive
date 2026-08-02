package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iniwex5/vohive/internal/config"
	"github.com/iniwex5/vohive/internal/device"
	"github.com/iniwex5/vohive/internal/vowifihost"
)

func TestVoWiFiEnableHTTPReturnsAcceptedAndDisablePreemptsHandshake(t *testing.T) {
	gin.SetMode(gin.TestMode)
	pool := device.NewPool(&config.Config{})
	defer func() { _ = pool.Shutdown() }()
	deviceID := "dev-vowifi-http"
	setNestedPrivateField(t, pool, []string{"workers"}, map[string]*device.Worker{
		deviceID: {ID: deviceID},
	})

	host := vowifihost.NewManager()
	enableStarted := make(chan struct{})
	enableCanceled := make(chan struct{})
	var startOnce sync.Once
	var cancelOnce sync.Once
	host.SetLifecycleRunForTest(func(ctx context.Context, cmd vowifihost.LifecycleCommand) error {
		switch cmd.Kind {
		case vowifihost.LifecycleCommandEnable:
			startOnce.Do(func() { close(enableStarted) })
			<-ctx.Done()
			cancelOnce.Do(func() { close(enableCanceled) })
			return ctx.Err()
		case vowifihost.LifecycleCommandDisable:
			return nil
		default:
			return nil
		}
	})
	setNestedPrivateField(t, pool, []string{"vowifiHost"}, host)

	server := &Server{pool: pool}
	router := gin.New()
	router.POST("/devices/:device_id/vowifi/enable", server.handleVoWiFiEnable)
	router.POST("/devices/:device_id/vowifi/disable", server.handleVoWiFiDisable)

	enableRecorder := httptest.NewRecorder()
	enableRequest := httptest.NewRequest(http.MethodPost, "/devices/"+deviceID+"/vowifi/enable", nil)
	enableDone := make(chan struct{})
	go func() {
		router.ServeHTTP(enableRecorder, enableRequest)
		close(enableDone)
	}()
	select {
	case <-enableDone:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("VoWiFi enable HTTP request waited for the handshake")
	}
	if enableRecorder.Code != http.StatusAccepted {
		t.Fatalf("enable status = %d, want %d; body=%s", enableRecorder.Code, http.StatusAccepted, enableRecorder.Body.String())
	}
	select {
	case <-enableStarted:
	case <-time.After(time.Second):
		t.Fatal("accepted VoWiFi enable did not start its lifecycle")
	}

	disableRecorder := httptest.NewRecorder()
	disableRequest := httptest.NewRequest(http.MethodPost, "/devices/"+deviceID+"/vowifi/disable", nil)
	disableDone := make(chan struct{})
	go func() {
		router.ServeHTTP(disableRecorder, disableRequest)
		close(disableDone)
	}()
	select {
	case <-disableDone:
	case <-time.After(time.Second):
		t.Fatal("VoWiFi disable HTTP request did not preempt the handshake")
	}
	if disableRecorder.Code != http.StatusOK {
		t.Fatalf("disable status = %d, want %d; body=%s", disableRecorder.Code, http.StatusOK, disableRecorder.Body.String())
	}
	select {
	case <-enableCanceled:
	case <-time.After(time.Second):
		t.Fatal("VoWiFi disable completed without canceling the enable context")
	}
}
