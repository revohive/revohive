package runtimehost

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iniwex5/vowifi-go/internal/swu"
	"github.com/iniwex5/vowifi-go/runtimehost/identity"
	"go.uber.org/zap"
)

func (i *Instance) rebindIMSAfterSWuNetworkChange(ctx context.Context, req StartRequest, prepared *identity.PreparedSession, swuCfg *swu.Config, session *swu.Session, change swu.InnerNetworkChange) error {
	if i == nil || session == nil {
		return errors.New("runtime IMS rebind session unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := i.lockLifecycle(ctx); err != nil {
		return err
	}
	publishState := false
	defer func() {
		i.unlockLifecycle()
		if publishState {
			i.publish(context.Background(), "state")
		}
	}()

	i.mu.Lock()
	if i.stopped || i.swuSession != session {
		i.mu.Unlock()
		return context.Canceled
	}
	oldService := i.service
	i.service = nil
	i.state.IMSReady = false
	i.state.SMSReady = false
	i.state.LastReason = "swu_inner_network_rebind"
	i.state.UpdatedAt = time.Now()
	if i.obs == nil {
		i.obs = make(map[string]any)
	}
	i.obs["ims_ready"] = false
	i.obs["sms_ready"] = false
	i.obs["sms_service"] = false
	i.obs["status"] = i.state.LastReason
	i.mu.Unlock()
	publishState = true

	logger := currentLogger()
	logger.Info("SWu 重认证内层网络变化，正在重建 IMS",
		zap.String("trace_id", req.TraceID),
		zap.String("device_id", req.DeviceID),
		zap.String("old_ipv4", fmt.Sprint(change.Previous.IPv4Addrs)),
		zap.String("new_ipv4", fmt.Sprint(change.Current.IPv4Addrs)),
		zap.String("old_ipv6", fmt.Sprint(change.Previous.IPv6Addrs)),
		zap.String("new_ipv6", fmt.Sprint(change.Current.IPv6Addrs)),
	)
	if err := closeIMSServiceForNetworkChange(ctx, oldService); err != nil {
		return fmt.Errorf("close IMS service for SWu network change: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	i.mu.RLock()
	aborted := i.stopped || i.swuSession != session
	i.mu.RUnlock()
	if aborted {
		return context.Canceled
	}

	newService, err := createAndStartIMSService(ctx, req, prepared, swuCfg, session)
	if err != nil {
		return fmt.Errorf("start IMS service after SWu network change: %w", err)
	}

	i.mu.Lock()
	if i.stopped || i.swuSession != session {
		i.mu.Unlock()
		_ = closeIMSServiceForNetworkChange(context.Background(), newService)
		return context.Canceled
	}
	i.service = newService
	if i.obs == nil {
		i.obs = make(map[string]any)
	}
	i.obs["sms_service"] = true
	i.mu.Unlock()
	logger.Info("IMS 已基于重认证后的内层网络重新启动，等待 REGISTER",
		zap.String("trace_id", req.TraceID),
		zap.String("device_id", req.DeviceID),
	)
	return nil
}
