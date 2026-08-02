package runtimehost

import (
	"context"
	"errors"
	"time"

	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
)

func (i *Instance) Stop(ctx context.Context) error {
	if i == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	i.mu.Lock()
	if i.stopped {
		i.mu.Unlock()
		return nil
	}
	i.stopped = true
	session := i.swuSession
	service := i.service
	i.swuSession = nil
	i.service = nil
	i.state.Phase = PhaseStopped
	i.state.TunnelReady = false
	i.state.IMSReady = false
	i.state.SMSReady = false
	i.state.UpdatedAt = time.Now()
	i.state.LastReason = "stopped"
	i.mu.Unlock()
	i.publish(context.Background(), "state")

	serviceErr := closeIMSService(ctx, service)
	if session != nil {
		// §2.8 note4: Stop must honour ctx (the host uses a ~10s timeout), so
		// bound session teardown and let it finish in the background on timeout.
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = session.Close()
		}()
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
	// A rebind owns any IMS service it detached before Stop claimed the
	// Instance. Join that transaction after the live service and SWu session
	// have been revoked, so a timeout cannot leave a usable old tunnel behind.
	lifecycleErr := i.lockLifecycle(ctx)
	if lifecycleErr == nil {
		i.unlockLifecycle()
	}
	return errors.Join(serviceErr, lifecycleErr)
}

func (i *Instance) StopShared(ctx context.Context) error {
	return i.Stop(ctx)
}

func closeIMSService(ctx context.Context, service messaging.Service) error {
	if closer, ok := service.(interface{ CloseContext(context.Context) error }); ok {
		return closer.CloseContext(ctx)
	}
	if closer, ok := service.(interface{ Close() error }); ok {
		return closer.Close()
	}
	return nil
}

func closeIMSServiceForNetworkChange(ctx context.Context, service messaging.Service) error {
	if closer, ok := service.(interface {
		CloseForNetworkChange(context.Context) error
	}); ok {
		return closer.CloseForNetworkChange(ctx)
	}
	return closeIMSService(ctx, service)
}
