package siptransport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/ipsec3gpp"
	"go.uber.org/zap"
)

func (t *SIPNetworkTransport) InstallIPSec3GPP(ctx context.Context, policy ipsec3gpp.Policy) (func() error, error) {
	if t == nil || t.network == nil {
		return nil, net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	t.installMu.Lock()
	defer t.installMu.Unlock()
	t.mu.RLock()
	started, installed, closed := t.started, t.installed, t.closed
	t.mu.RUnlock()
	if closed {
		return nil, net.ErrClosed
	}
	if !started {
		return nil, errors.New("IMS SIP network transport is not started")
	}
	if installed {
		return nil, errors.New("IMS SIP IPsec3GPP policy already installed")
	}
	if !policy.LocalIP.Equal(t.localIP) || !policy.RemoteIP.Equal(t.remoteIP) {
		return nil, errors.New("IMS SIP IPsec3GPP policy address mismatch")
	}

	removeTransform, err := t.network.InstallIPSec3GPP(ctx, policy)
	if err != nil {
		return nil, err
	}
	var inboundDone chan struct{}
	fail := func(err error, flow *protectedClientFlow, listener net.Listener) (func() error, error) {
		var cleanupErr error
		if flow != nil {
			cleanupErr = errors.Join(cleanupErr, flow.Close())
		}
		if listener != nil {
			cleanupErr = errors.Join(cleanupErr, listener.Close())
			if inboundDone != nil {
				<-inboundDone
			}
			cleanupErr = errors.Join(cleanupErr, t.closeServerFlows())
		}
		cleanupErr = errors.Join(cleanupErr, removeTransform())
		return nil, errors.Join(err, cleanupErr)
	}

	inboundListener, err := t.network.ListenTCPKeepalive(ctx, &net.TCPAddr{IP: t.localIP, Port: policy.FlowS.LocalPort}, sipTCPKeepalivePeriod)
	if err != nil {
		return fail(err, nil, nil)
	}
	var inboundObserver func(sipPacketObservation)
	if t.sipDump != nil {
		inboundObserver = t.sipDump.observe
	}
	inboundListener = &observedListener{Listener: inboundListener, observer: inboundObserver, onAccept: t.observeServerFlow}
	readyInboundListener := newServeReadyListener(inboundListener)
	inboundListener = readyInboundListener
	inboundErrCh := make(chan error, 1)
	inboundDone = make(chan struct{})
	go func() {
		defer close(inboundDone)
		defer close(inboundErrCh)
		if err := t.server.ServeTCP(inboundListener); err != nil {
			inboundErrCh <- err
		}
	}()
	if err := waitForSIPServeReady(ctx, "tcp listener", readyInboundListener.Ready(), inboundErrCh); err != nil {
		return fail(err, nil, inboundListener)
	}

	protectedFlow, err := t.openProtectedClientFlow(ctx, policy.FlowC.LocalPort, policy.FlowC.RemotePort)
	if err != nil {
		return fail(err, nil, inboundListener)
	}
	select {
	case err, ok := <-inboundErrCh:
		if !ok || err == nil {
			err = errors.New("IMS SIP server TCP listener stopped during installation")
		}
		return fail(err, protectedFlow, inboundListener)
	default:
	}
	protectedClient, err := sipgo.NewClient(t.ua,
		sipgo.WithClientHostname(t.localIP.String()),
		sipgo.WithClientPort(policy.FlowC.LocalPort),
		sipgo.WithClientConnectionAddr(protectedFlow.conn.LocalAddr().String()),
		sipgo.WithClientNAT(),
	)
	if err != nil {
		return fail(err, protectedFlow, inboundListener)
	}

	protectedRemote := net.JoinHostPort(t.remoteIP.String(), fmt.Sprint(policy.FlowC.RemotePort))
	var cleanupOnce sync.Once
	var cleanupErr error
	cleanup := func() error {
		cleanupOnce.Do(func() {
			t.clientFlowMu.Lock()
			t.mu.Lock()
			flow := t.protectedFlow
			retiredFlows := append([]*protectedClientFlow(nil), t.retiredProtectedFlows...)
			pending := t.pendingRekey
			transformCleanups := append([]func() error(nil), t.transformCleanups...)
			if len(transformCleanups) == 0 {
				transformCleanups = append(transformCleanups, removeTransform)
			}
			t.protectedFlow = nil
			t.protectedClientPort = 0
			t.protectedRemotePort = 0
			t.activeTransformCleanup = nil
			t.transformCleanups = nil
			t.retiredProtectedFlows = nil
			t.pendingRekey = nil
			t.activeClient = nil
			t.activeRemoteAddr = ""
			t.activeNetwork = ""
			t.inboundAddr = ""
			t.inboundTransportReady = false
			t.serverFlowActive = false
			t.installed = false
			t.mu.Unlock()
			if flow != nil {
				cleanupErr = errors.Join(cleanupErr, flow.Close())
			}
			for _, retired := range retiredFlows {
				if retired != nil && retired != flow {
					cleanupErr = errors.Join(cleanupErr, retired.Close())
				}
			}
			if pending != nil {
				cleanupErr = errors.Join(cleanupErr, pending.cleanupResources())
			}
			t.clientFlowMu.Unlock()
			cleanupErr = errors.Join(cleanupErr, inboundListener.Close())
			<-inboundDone
			cleanupErr = errors.Join(cleanupErr, t.closeServerFlows())
			for _, remove := range transformCleanups {
				if remove != nil {
					cleanupErr = errors.Join(cleanupErr, remove())
				}
			}
		})
		return cleanupErr
	}

	t.mu.Lock()
	if t.closed || t.installed || protectedFlow.Ended() {
		flowEnded := protectedFlow.Ended()
		t.mu.Unlock()
		_ = cleanup()
		_ = protectedFlow.Close()
		if flowEnded {
			return nil, errors.New("IMS protected SIP client flow closed during installation")
		}
		return nil, net.ErrClosed
	}
	t.protectedFlow = protectedFlow
	t.protectedClientPort = policy.FlowC.LocalPort
	t.protectedRemotePort = policy.FlowC.RemotePort
	t.activeTransformCleanup = removeTransform
	t.transformCleanups = append(t.transformCleanups[:0], removeTransform)
	t.activeClient = protectedClient
	t.activeRemoteAddr = protectedRemote
	t.activeNetwork = "tcp"
	t.inboundAddr = inboundListener.Addr().String()
	t.inboundTransportReady = true
	t.installCleanup = cleanup
	t.installed = true
	handler := t.inboundTransportHandler
	t.mu.Unlock()
	go t.monitorInboundListener(inboundErrCh)
	if handler != nil {
		handler(true, nil)
	}
	return cleanup, nil
}

type sipNetworkIPSecRekey struct {
	transport       *SIPNetworkTransport
	policy          ipsec3gpp.Policy
	flow            *protectedClientFlow
	client          *sipgo.Client
	remoteAddr      string
	removeTransform func() error

	mu          sync.Mutex
	state       uint8 // 0=pending, 1=committed, 2=aborted
	cleanupOnce sync.Once
	cleanupErr  error
}

func (t *SIPNetworkTransport) BeginIPSec3GPPRekey(ctx context.Context, policy ipsec3gpp.Policy) (ipsec3gpp.Rekey, error) {
	if t == nil || t.network == nil {
		return nil, net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	t.installMu.Lock()
	defer t.installMu.Unlock()
	t.mu.RLock()
	started, installed, closed := t.started, t.installed, t.closed
	activeLocalPort := t.protectedClientPort
	activeRemotePort := t.protectedRemotePort
	pending := t.pendingRekey
	t.mu.RUnlock()
	if closed {
		return nil, net.ErrClosed
	}
	if !started || !installed {
		return nil, errors.New("IMS SIP active IPsec3GPP policy unavailable")
	}
	if pending != nil {
		return nil, errors.New("IMS SIP IPsec3GPP rekey already pending")
	}
	if !policy.LocalIP.Equal(t.localIP) || !policy.RemoteIP.Equal(t.remoteIP) {
		return nil, errors.New("IMS SIP IPsec3GPP rekey address mismatch")
	}
	if policy.FlowS.LocalPort <= 0 || policy.FlowS.LocalPort != policy.LocalPortS {
		return nil, errors.New("IMS SIP IPsec3GPP rekey server port unavailable")
	}
	if inboundPort := sipPortFromAddr(t.InboundAddr()); inboundPort != policy.FlowS.LocalPort {
		return nil, fmt.Errorf("IMS SIP IPsec3GPP rekey changed listener port from %d to %d", inboundPort, policy.FlowS.LocalPort)
	}
	if policy.FlowC.LocalPort == activeLocalPort {
		return nil, fmt.Errorf("IMS SIP IPsec3GPP rekey reused protected client port %d", activeLocalPort)
	}
	if policy.FlowC.RemotePort != activeRemotePort {
		return nil, fmt.Errorf("IMS SIP IPsec3GPP rekey changed P-CSCF server port from %d to %d", activeRemotePort, policy.FlowC.RemotePort)
	}

	removeTransform, err := t.network.InstallIPSec3GPP(ctx, policy)
	if err != nil {
		return nil, err
	}
	fail := func(err error, flow *protectedClientFlow) (ipsec3gpp.Rekey, error) {
		if flow != nil {
			_ = flow.Close()
		}
		_ = removeTransform()
		return nil, err
	}
	flow, err := t.openProtectedClientFlow(ctx, policy.FlowC.LocalPort, policy.FlowC.RemotePort)
	if err != nil {
		return fail(err, nil)
	}
	client, err := sipgo.NewClient(t.ua,
		sipgo.WithClientHostname(t.localIP.String()),
		sipgo.WithClientPort(policy.FlowC.LocalPort),
		sipgo.WithClientConnectionAddr(flow.conn.LocalAddr().String()),
		sipgo.WithClientNAT(),
	)
	if err != nil {
		return fail(err, flow)
	}
	rekey := &sipNetworkIPSecRekey{
		transport:       t,
		policy:          policy,
		flow:            flow,
		client:          client,
		remoteAddr:      net.JoinHostPort(t.remoteIP.String(), fmt.Sprint(policy.FlowC.RemotePort)),
		removeTransform: removeTransform,
	}
	t.mu.Lock()
	if t.closed || !t.installed || t.pendingRekey != nil || flow.Ended() {
		t.mu.Unlock()
		_ = rekey.cleanupResources()
		if flow.Ended() {
			return nil, errors.New("IMS pending rekey client flow closed during setup")
		}
		return nil, net.ErrClosed
	}
	t.pendingRekey = rekey
	t.mu.Unlock()
	return rekey, nil
}

func (r *sipNetworkIPSecRekey) Do(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	if r == nil || r.transport == nil || req == nil {
		return nil, ErrNoSIPTransport
	}
	r.mu.Lock()
	pending := r.state == 0
	client := r.client
	flow := r.flow
	remoteAddr := r.remoteAddr
	r.mu.Unlock()
	if !pending || client == nil || flow == nil || flow.Ended() {
		return nil, errors.New("IMS pending IPsec3GPP rekey path unavailable")
	}
	if !strings.EqualFold(req.Transport(), "tcp") {
		return nil, fmt.Errorf("IMS SIP rekey request transport %q is not TCP", req.Transport())
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if r.transport.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.transport.timeout)
		defer cancel()
	}
	req.SetDestination(remoteAddr)
	return client.Do(ctx, req)
}

func (r *sipNetworkIPSecRekey) Commit() error {
	if r == nil || r.transport == nil {
		return errors.New("IMS pending IPsec3GPP rekey unavailable")
	}
	t := r.transport
	t.installMu.Lock()
	defer t.installMu.Unlock()
	r.mu.Lock()
	if r.state == 1 {
		r.mu.Unlock()
		return nil
	}
	if r.state != 0 {
		r.mu.Unlock()
		return errors.New("IMS pending IPsec3GPP rekey was aborted")
	}
	t.mu.Lock()
	if t.closed || !t.installed || t.pendingRekey != r || r.flow == nil || r.flow.Ended() {
		t.mu.Unlock()
		r.mu.Unlock()
		return net.ErrClosed
	}
	oldFlow := t.protectedFlow
	oldTransformCleanup := t.activeTransformCleanup
	t.protectedFlow = r.flow
	t.protectedClientPort = r.policy.FlowC.LocalPort
	t.protectedRemotePort = r.policy.FlowC.RemotePort
	t.activeClient = r.client
	t.activeRemoteAddr = r.remoteAddr
	t.activeNetwork = "tcp"
	t.activeTransformCleanup = r.removeTransform
	t.transformCleanups = append(t.transformCleanups, r.removeTransform)
	if oldFlow != nil && oldFlow != r.flow {
		t.retiredProtectedFlows = append(t.retiredProtectedFlows, oldFlow)
	}
	t.pendingRekey = nil
	r.state = 1
	t.mu.Unlock()
	r.mu.Unlock()

	if oldFlow != nil || oldTransformCleanup != nil {
		go t.retireSecurityGeneration(oldFlow, oldTransformCleanup)
	}
	t.logger.Info("IMS protected IPsec3GPP generation 已切换",
		zap.String("local", r.flow.conn.LocalAddr().String()),
		zap.String("remote", r.flow.conn.RemoteAddr().String()),
		zap.Duration("old_sa_retire_delay", securityAssociationRetireDelay),
	)
	return nil
}

func (r *sipNetworkIPSecRekey) Abort() error {
	if r == nil || r.transport == nil {
		return nil
	}
	t := r.transport
	t.installMu.Lock()
	r.mu.Lock()
	if r.state == 1 || r.state == 2 {
		r.mu.Unlock()
		t.installMu.Unlock()
		return nil
	}
	r.state = 2
	t.mu.Lock()
	if t.pendingRekey == r {
		t.pendingRekey = nil
	}
	t.mu.Unlock()
	r.mu.Unlock()
	t.installMu.Unlock()
	return r.cleanupResources()
}

func (r *sipNetworkIPSecRekey) cleanupResources() error {
	if r == nil {
		return nil
	}
	r.cleanupOnce.Do(func() {
		if r.flow != nil {
			r.cleanupErr = errors.Join(r.cleanupErr, r.flow.Close())
		}
		if r.removeTransform != nil {
			r.cleanupErr = errors.Join(r.cleanupErr, r.removeTransform())
		}
	})
	return r.cleanupErr
}

func (t *SIPNetworkTransport) retireSecurityGeneration(flow *protectedClientFlow, removeTransform func() error) {
	timer := time.NewTimer(securityAssociationRetireDelay)
	defer timer.Stop()
	<-timer.C
	if flow != nil {
		_ = flow.Close()
	}
	if removeTransform != nil {
		_ = removeTransform()
	}
	t.mu.Lock()
	for i := range t.retiredProtectedFlows {
		if t.retiredProtectedFlows[i] != flow {
			continue
		}
		copy(t.retiredProtectedFlows[i:], t.retiredProtectedFlows[i+1:])
		t.retiredProtectedFlows = t.retiredProtectedFlows[:len(t.retiredProtectedFlows)-1]
		break
	}
	t.mu.Unlock()
}
