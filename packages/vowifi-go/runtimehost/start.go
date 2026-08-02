package runtimehost

import (
	"context"
	"errors"
	"time"

	"github.com/iniwex5/vowifi-go/internal/swu"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/identity"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
)

func createAndStartIMSService(ctx context.Context, req StartRequest, prepared *identity.PreparedSession, swuCfg *swu.Config, session *swu.Session) (messaging.Service, error) {
	if newIMSServiceForStart == nil {
		return nil, errors.New("IMS service factory unavailable")
	}
	service, err := newIMSServiceForStart(req, prepared, swuCfg, session)
	if err != nil {
		return nil, err
	}
	if starter, ok := service.(interface{ Start(context.Context) error }); ok {
		if err := starter.Start(context.WithoutCancel(ctx)); err != nil {
			_ = closeIMSService(context.Background(), service)
			return nil, err
		}
	}
	return service, nil
}

func (i *Instance) lockLifecycle(ctx context.Context) error {
	if i == nil {
		return errors.New("runtime instance unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	i.lifecycleOnce.Do(func() {
		i.lifecycleToken = make(chan struct{}, 1)
		i.lifecycleToken <- struct{}{}
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-i.lifecycleToken:
		return nil
	}
}

func (i *Instance) unlockLifecycle() {
	i.lifecycleToken <- struct{}{}
}

func Start(ctx context.Context, req StartRequest) (*Instance, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now()
	state := State{
		DeviceID:      req.DeviceID,
		Phase:         PhaseSIMReady,
		DataplaneMode: DataplaneModeUserspace,
		SIMReady:      req.SIM != nil,
		AccessReady:   req.Access != nil,
		NetworkMode:   req.NetworkMode,
		LastReason:    "sim_ready",
		UpdatedAt:     now,
	}
	inst := &Instance{
		state: state,
		obs: map[string]any{
			"phase":          string(state.Phase),
			"dataplane_mode": state.DataplaneMode,
			"status":         "not_implemented",
		},
	}
	// Contract §2.8 note1: poll ShouldRun (and ctx) between every phase and
	// abort — still returning a non-nil Instance the host can Stop — the moment
	// either goes false.
	proceed := func() bool {
		if req.ShouldRun != nil && !req.ShouldRun() {
			inst.setError("aborted", "runtime start aborted", "should_run=false")
			return false
		}
		if err := ctx.Err(); err != nil {
			inst.setError("context", err.Error(), "context canceled")
			return false
		}
		return true
	}
	if !proceed() {
		return inst, context.Canceled
	}
	if req.BeforeStart != nil {
		cfg := SessionConfig{
			DeviceID:    req.DeviceID,
			TraceID:     req.TraceID,
			NetworkMode: req.NetworkMode,
			Proxy:       req.Proxy,
		}
		if err := req.BeforeStart(ctx, cfg); err != nil {
			inst.setError("before_start", err.Error(), "before_start_failed")
			return inst, err
		}
	}
	if !proceed() {
		return inst, context.Canceled
	}
	prepared := req.Prepared
	if prepared == nil {
		p, err := identity.PrepareStart(identity.PrepareStartInput{
			DeviceID: req.DeviceID,
			Profile:  req.Profile,
			Access:   req.Access,
		})
		if err != nil {
			inst.setError("identity_prepare", err.Error(), "identity_prepare_failed")
			return inst, err
		}
		prepared = &p
		req.Prepared = prepared
	}
	serviceReq := req
	serviceReq.Dispatch = runtimeStateDispatcher{inst: inst, next: req.Dispatch}
	swuCfg, err := buildSWUConfig(req)
	if err != nil {
		inst.setError("swu_config", err.Error(), "swu_config_failed")
		return inst, err
	}
	if !proceed() {
		return inst, context.Canceled
	}
	var session *swu.Session
	swuCfg.OnInnerNetworkChange = func(changeCtx context.Context, change swu.InnerNetworkChange) error {
		return inst.rebindIMSAfterSWuNetworkChange(changeCtx, serviceReq, prepared, swuCfg, session, change)
	}
	session, err = connectSWUForStart(ctx, swuCfg, currentLogger())
	if err != nil {
		errorClass := "swu_connect"
		reason := "swu_connect_failed"
		if stage := swutransport.TransportErrorStage(err); stage != "" {
			errorClass = stage
			reason = stage
		}
		inst.setError(errorClass, err.Error(), reason)
		return inst, err
	}
	// Re-check before declaring tunnel-ready: ShouldRun may have flipped during
	// the (potentially long) SWu bring-up. Tear down the freshly-built session
	// rather than publishing a ready state we were asked not to reach.
	if req.ShouldRun != nil && !req.ShouldRun() {
		_ = session.Close()
		inst.setError("aborted", "runtime start aborted", "should_run=false")
		return inst, context.Canceled
	}
	service, serviceErr := createAndStartIMSService(ctx, serviceReq, prepared, swuCfg, session)
	if serviceErr != nil {
		_ = session.Close()
		inst.setError("imscore", serviceErr.Error(), "imscore_create_failed")
		return inst, serviceErr
	}
	inst.mu.Lock()
	inst.swuSession = session
	inst.service = service
	inst.state.TunnelReady = true
	inst.state.Phase = PhaseReady
	inst.state.LastErrorClass = ""
	inst.state.LastError = ""
	inst.state.LastReason = "tunnel_ready"
	inst.state.UpdatedAt = time.Now()
	if inst.obs == nil {
		inst.obs = make(map[string]any)
	}
	inst.obs["status"] = inst.state.LastReason
	inst.obs["phase"] = string(PhaseReady)
	inst.obs["tunnel_ready"] = true
	inst.obs["ims_ready"] = inst.state.IMSReady
	inst.obs["sms_ready"] = inst.state.SMSReady
	inst.obs["sms_service"] = inst.service != nil
	inst.obs["epdg"] = swuCfg.RemoteAddr
	transportMode := swuCfg.Transport.Mode
	if transportMode == "" {
		transportMode = swutransport.TransportModeDirect
	}
	inst.obs["outer_transport"] = string(transportMode)
	if proxy := swuCfg.Transport.SOCKS5; proxy != nil {
		inst.obs["upstream_proxy_id"] = proxy.ID
		inst.obs["upstream_proxy_addr"] = proxy.Addr
		inst.obs["upstream_proxy_dns"] = append([]string(nil), proxy.DNSServers...)
	}
	inst.mu.Unlock()
	inst.publish(ctx, "state")
	if req.Dispatch != nil {
		data := map[string]any{
			"epdg":            swuCfg.RemoteAddr,
			"dataplane_mode":  DataplaneModeUserspace,
			"outer_transport": string(transportMode),
		}
		if proxy := swuCfg.Transport.SOCKS5; proxy != nil {
			data["upstream_proxy_id"] = proxy.ID
		}
		req.Dispatch.Dispatch(ctx, eventhost.Generic{
			DevID: req.DeviceID,
			Kind:  "runtime_tunnel_ready",
			Data:  data,
		})
	}
	return inst, nil
}
