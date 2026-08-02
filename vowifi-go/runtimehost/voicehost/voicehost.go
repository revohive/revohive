package voicehost

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
)

const (
	DefaultSimulateCallHoldSeconds = 3
	MaxSimulateCallHoldSeconds     = 60
)

var ErrNotImplemented = errors.New("vowifi-go voicehost: not implemented")

type Gateway struct {
	mu         sync.RWMutex
	started    bool
	notifier   any
	dispatcher eventhost.Dispatcher
	client     any
	agents     map[string]*VoiceAgent
}

type VoiceAgent struct {
	DeviceID string
}

type SimulateCallRequest struct {
	Callee      string
	HoldSeconds int
	OnConnected func()
}

type SimulateCallResult struct {
	Success    bool
	DurationMs int64
	Reason     string
}

func NewGateway() *Gateway {
	return &Gateway{agents: make(map[string]*VoiceAgent)}
}

func (g *Gateway) Start(context.Context) error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	g.started = true
	g.mu.Unlock()
	return nil
}

func (g *Gateway) Stop() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	g.started = false
	g.mu.Unlock()
	return nil
}

func (g *Gateway) SetNotifier(n any) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.notifier = n
	g.mu.Unlock()
}

func (g *Gateway) SetEventDispatcher(d eventhost.Dispatcher) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.dispatcher = d
	g.mu.Unlock()
}

func (g *Gateway) SetClientAdapter(client any) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.client = client
	g.mu.Unlock()
}

func (g *Gateway) GetAgent(deviceID string) *VoiceAgent {
	if g == nil || deviceID == "" {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.agents == nil {
		g.agents = make(map[string]*VoiceAgent)
	}
	if agent := g.agents[deviceID]; agent != nil {
		return agent
	}
	agent := &VoiceAgent{DeviceID: deviceID}
	g.agents[deviceID] = agent
	return agent
}

func (g *Gateway) DeviceStatus(deviceID string) any {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return map[string]any{
		"device_id": deviceID,
		"started":   g != nil && g.started,
	}
}

func (g *Gateway) SimulateCall(ctx context.Context, deviceID string, req SimulateCallRequest) (SimulateCallResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return SimulateCallResult{Success: false, Reason: err.Error()}, err
	}
	if req.OnConnected != nil {
		req.OnConnected()
	}
	hold := req.HoldSeconds
	if hold <= 0 {
		hold = DefaultSimulateCallHoldSeconds
	}
	if hold > MaxSimulateCallHoldSeconds {
		hold = MaxSimulateCallHoldSeconds
	}
	return SimulateCallResult{Success: false, DurationMs: int64(time.Duration(hold) * time.Second / time.Millisecond), Reason: ErrNotImplemented.Error()}, ErrNotImplemented
}

func (g *Gateway) HandleClientInvite(context.Context, string, any) (any, error) {
	return nil, ErrNotImplemented
}

func (g *Gateway) HandleClientCancel(context.Context, string, any) error {
	return ErrNotImplemented
}

func (g *Gateway) HandleClientPrack(context.Context, string, any) error {
	return ErrNotImplemented
}

func (g *Gateway) HandleClientAck(context.Context, string, any) error {
	return ErrNotImplemented
}

func (g *Gateway) HandleClientBye(context.Context, string, any) error {
	return ErrNotImplemented
}

func (g *Gateway) StartPCAP(string) error {
	return ErrNotImplemented
}

func (g *Gateway) StopPCAP() error {
	return ErrNotImplemented
}
