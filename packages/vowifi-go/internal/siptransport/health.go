package siptransport

import (
	"context"
	"errors"
	"fmt"

	imsnet "github.com/iniwex5/vowifi-go/internal/netstack"
	"go.uber.org/zap"
)

func (t *SIPNetworkTransport) NetworkStats() imsnet.BridgeStats {
	if t == nil || t.network == nil {
		return imsnet.BridgeStats{}
	}
	return t.network.Stats()
}

// SetInboundTransportHandler observes protected listener readiness changes.
func (t *SIPNetworkTransport) SetInboundTransportHandler(handler func(bool, error)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.inboundTransportHandler = handler
	ready := t.inboundTransportReady && t.installed && !t.closed
	t.mu.Unlock()
	if ready && handler != nil {
		handler(true, nil)
	}
}

// InboundTransportReady reports whether the protected server-port listener can
// accept a new P-CSCF connection. It intentionally does not depend on whether
// an accepted connection happens to be active at this instant.
func (t *SIPNetworkTransport) InboundTransportReady() bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.inboundTransportReady && t.installed && !t.closed
}

// ServerFlowActive is connection-level telemetry, not registration health.
func (t *SIPNetworkTransport) ServerFlowActive() bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.serverFlowActive && t.inboundTransportReady && t.installed && !t.closed
}

// ClientFlowActive reports whether the current protected client connection is
// usable. A false value is repaired on demand by the next SIP request.
func (t *SIPNetworkTransport) ClientFlowActive() bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.protectedFlow != nil && !t.protectedFlow.Ended() && !t.closed
}

func (t *SIPNetworkTransport) monitorInboundListener(errorsCh <-chan error) {
	if t == nil || errorsCh == nil {
		return
	}
	serveErr, ok := <-errorsCh
	if !ok || serveErr == nil {
		serveErr = errors.New("IMS SIP server TCP listener stopped")
	}
	t.mu.Lock()
	expected := t.closed || !t.installed
	t.inboundTransportReady = false
	handler := t.inboundTransportHandler
	t.mu.Unlock()
	fields := []zap.Field{zap.String("role", "inbound_listener"), zap.Error(serveErr)}
	if expected {
		t.logger.Info("IMS TCP inbound listener 已停止", fields...)
		return
	}
	t.logger.Warn("IMS TCP inbound listener 异常退出", fields...)
	if handler != nil {
		handler(false, fmt.Errorf("inbound_listener: %w", serveErr))
	}
}

func (t *SIPNetworkTransport) Close() error {
	if t == nil {
		return nil
	}
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		cancel := t.serveCancel
		cleanup := t.installCleanup
		started := t.started
		bootstrapDone := t.bootstrapServeDone
		t.installCleanup = nil
		t.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if cleanup != nil {
			t.closeErr = errors.Join(t.closeErr, cleanup())
		}
		if t.bootstrapConn != nil {
			t.closeErr = errors.Join(t.closeErr, t.bootstrapConn.Close())
		}
		if started && bootstrapDone != nil {
			<-bootstrapDone
		}
		if t.ua != nil {
			t.closeErr = errors.Join(t.closeErr, t.ua.Close())
		}
		if t.network != nil {
			t.closeErr = errors.Join(t.closeErr, t.network.Close())
		}
		if err := closeSIPDiagnosticLogger(t.sipDump); err != nil {
			t.logger.Warn("IMS SIP diagnostic logger close failed", zap.Error(err))
		}
	})
	return t.closeErr
}

func waitForSIPServeReady(ctx context.Context, role string, ready <-chan struct{}, serveErr <-chan error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if ready == nil {
		return fmt.Errorf("IMS SIP %s readiness signal unavailable", role)
	}
	readyCtx, cancel := context.WithTimeout(ctx, sipServeReadyTimeout)
	defer cancel()
	select {
	case <-ready:
		return nil
	default:
	}
	select {
	case <-ready:
		return nil
	case err, ok := <-serveErr:
		if !ok || err == nil {
			return fmt.Errorf("IMS SIP %s stopped before ready", role)
		}
		return err
	case <-readyCtx.Done():
		return fmt.Errorf("IMS SIP %s did not become ready: %w", role, readyCtx.Err())
	}
}
