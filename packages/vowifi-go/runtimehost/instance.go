package runtimehost

import (
	"context"
	"sync"
	"time"

	"github.com/iniwex5/vowifi-go/internal/swu"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
)

type Instance struct {
	lifecycleOnce  sync.Once
	lifecycleToken chan struct{}
	mu             sync.RWMutex
	state          State
	service        messaging.Service
	swuSession     *swu.Session
	observers      []Observer
	notifier       func(string)
	smsNotifier    func(dev, sender, content string, ts time.Time)
	stopped        bool
	obs            map[string]any
}

func (i *Instance) State() State {
	if i == nil {
		return State{}
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.state
}

func (i *Instance) RuntimeState() State {
	return i.State()
}

func (i *Instance) Status() string {
	if i == nil {
		return "VoWiFi: STOPPED"
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	if i.stopped {
		return "VoWiFi: STOPPED"
	}
	if i.state.LastReason != "" {
		return i.state.LastReason
	}
	if i.state.Phase != "" {
		return string(i.state.Phase)
	}
	return "VoWiFi: INIT"
}

func (i *Instance) Obs() map[string]interface{} {
	if i == nil {
		return nil
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make(map[string]interface{}, len(i.obs)+3)
	for k, v := range i.obs {
		out[k] = v
	}
	out["status"] = i.Status()
	out["phase"] = string(i.state.Phase)
	out["dataplane_mode"] = i.state.DataplaneMode
	return out
}

func (i *Instance) Service() Service {
	if i == nil {
		return nil
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.service
}

func (i *Instance) AddObserver(o Observer) {
	if i == nil || o == nil {
		return
	}
	i.mu.Lock()
	i.observers = append(i.observers, o)
	state := i.state
	i.mu.Unlock()
	if !state.UpdatedAt.IsZero() || state.Phase != "" || state.DeviceID != "" {
		o.OnRuntimeHostEvent(context.Background(), Event{Type: "state", State: state, Time: time.Now()})
	}
}

func (i *Instance) SetNotifier(n func(string)) {
	if i == nil {
		return
	}
	i.mu.Lock()
	i.notifier = n
	i.mu.Unlock()
}

func (i *Instance) SetSMSNotifier(n func(dev, sender, content string, ts time.Time)) {
	if i == nil {
		return
	}
	i.mu.Lock()
	i.smsNotifier = n
	i.mu.Unlock()
}

func (i *Instance) TriggerMOBIKE(oldIP, newIP string) error {
	if i == nil {
		return ErrNotImplemented
	}
	i.mu.Lock()
	if i.obs == nil {
		i.obs = make(map[string]any)
	}
	i.obs["mobike_old_ip"] = oldIP
	i.obs["mobike_new_ip"] = newIP
	session := i.swuSession
	i.mu.Unlock()
	if session != nil {
		return session.UpdateAddresses(oldIP, newIP)
	}
	return ErrNotImplemented
}

func (i *Instance) SendSMSWithResult(ctx context.Context, to, text string) (messaging.SendOutcome, error) {
	return i.SendSMSWithOptions(ctx, to, text, messaging.SendOptions{})
}

func (i *Instance) SendSMSWithOptions(ctx context.Context, to, text string, opts messaging.SendOptions) (messaging.SendOutcome, error) {
	svc := i.Service()
	if svc == nil {
		return messaging.SendOutcome{}, ErrNotImplemented
	}
	return svc.SendSMSWithOptions(ctx, to, text, opts)
}

func (i *Instance) GetSMSDeliveryStatus(messageID string) (*messaging.DeliveryStatus, error) {
	svc := i.Service()
	if svc == nil {
		return nil, ErrNotImplemented
	}
	return svc.GetSMSDeliveryStatus(messageID)
}
