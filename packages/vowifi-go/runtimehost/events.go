package runtimehost

import (
	"context"
	"strings"
	"time"

	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
)

func (i *Instance) setError(class, message, reason string) {
	if i == nil {
		return
	}
	i.mu.Lock()
	i.state.LastErrorClass = class
	i.state.LastError = message
	i.state.LastReason = reason
	i.state.UpdatedAt = time.Now()
	if i.obs == nil {
		i.obs = make(map[string]any)
	}
	i.obs["last_error_class"] = class
	i.obs["last_error"] = message
	i.obs["last_reason"] = reason
	i.mu.Unlock()
	i.publish(context.Background(), "state")
}

func (i *Instance) publish(ctx context.Context, typ string) {
	i.mu.RLock()
	observers := append([]Observer(nil), i.observers...)
	state := i.state
	i.mu.RUnlock()
	if len(observers) == 0 {
		return
	}
	ev := Event{Type: typ, State: state, Time: time.Now()}
	for _, o := range observers {
		if o != nil {
			o.OnRuntimeHostEvent(ctx, ev)
		}
	}
}

type runtimeStateDispatcher struct {
	inst *Instance
	next eventhost.Dispatcher
}

func (d runtimeStateDispatcher) Dispatch(ctx context.Context, e eventhost.Event) {
	if d.inst != nil && e != nil {
		d.inst.applyIMSRuntimeEvent(ctx, e)
	}
	if d.next != nil {
		d.next.Dispatch(ctx, e)
	}
}

func (i *Instance) applyIMSRuntimeEvent(ctx context.Context, e eventhost.Event) {
	if i == nil || e == nil {
		return
	}
	now := time.Now()
	var changed bool
	i.mu.Lock()
	if i.obs == nil {
		i.obs = make(map[string]any)
	}
	switch e.Type() {
	case eventhost.EventTypeIMSRegistered:
		if !i.state.IMSReady || i.state.LastReason != eventhost.EventTypeIMSRegistered {
			i.state.IMSReady = true
			i.state.LastReason = eventhost.EventTypeIMSRegistered
			i.state.UpdatedAt = now
			i.obs["ims_ready"] = true
			i.obs["status"] = i.state.LastReason
			changed = true
		}
	case eventhost.EventTypeSMSReady:
		if !i.state.SMSReady || i.state.LastReason != eventhost.EventTypeSMSReady {
			i.state.SMSReady = true
			i.state.LastReason = eventhost.EventTypeSMSReady
			i.state.UpdatedAt = now
			i.obs["sms_ready"] = true
			i.obs["status"] = i.state.LastReason
			changed = true
		}
	case eventhost.EventTypeIMSRecoveryNeeded:
		reason := eventhost.EventTypeIMSRecoveryNeeded
		if recovery, ok := e.(eventhost.IMSRecoveryNeeded); ok && strings.TrimSpace(recovery.Reason) != "" {
			reason = recovery.Reason
		}
		if i.state.IMSReady || i.state.SMSReady || i.state.LastReason != reason {
			i.state.IMSReady = false
			i.state.SMSReady = false
			i.state.LastReason = reason
			i.state.UpdatedAt = now
			i.obs["ims_ready"] = false
			i.obs["sms_ready"] = false
			i.obs["status"] = reason
			changed = true
		}
	}
	i.mu.Unlock()
	if changed {
		i.publish(ctx, "state")
	}
}
