package runtimehost

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/ipsec3gpp"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/simauth"
)

type runtimeHostTestAKAProvider struct{}

func (runtimeHostTestAKAProvider) CalculateAKA(rand, autn []byte) (simauth.AKAResult, error) {
	return simauth.AKAResult{}, nil
}

type runtimeHostSIPTransportStub struct{}

func (runtimeHostSIPTransportStub) Do(context.Context, *sip.Request) (*sip.Response, error) {
	return nil, errors.New("unused test SIP transport")
}

type runtimeHostRegistrarTransportStub struct {
	runtimeHostSIPTransportStub
	candidates []string
}

func (s runtimeHostRegistrarTransportStub) RegistrarCandidates() []string {
	return append([]string(nil), s.candidates...)
}

func (runtimeHostSIPTransportStub) InstallIPSec3GPP(context.Context, ipsec3gpp.Policy) (func() error, error) {
	return func() error { return nil }, nil
}

type runtimeHostRebindTestService struct {
	mu                  sync.Mutex
	starts              int
	networkChangeCloses int
	closes              int
	startEntered        chan struct{}
	startRelease        <-chan struct{}
	startEnteredOnce    sync.Once
}

func (s *runtimeHostRebindTestService) Start(context.Context) error {
	s.mu.Lock()
	s.starts++
	entered := s.startEntered
	release := s.startRelease
	s.mu.Unlock()
	if entered != nil {
		s.startEnteredOnce.Do(func() { close(entered) })
	}
	if release != nil {
		<-release
	}
	return nil
}

func (s *runtimeHostRebindTestService) CloseForNetworkChange(context.Context) error {
	s.mu.Lock()
	s.networkChangeCloses++
	s.mu.Unlock()
	return nil
}

func (s *runtimeHostRebindTestService) Close() error {
	s.mu.Lock()
	s.closes++
	s.mu.Unlock()
	return nil
}

func (s *runtimeHostRebindTestService) SendSMSWithOptions(context.Context, string, string, messaging.SendOptions) (messaging.SendOutcome, error) {
	return messaging.SendOutcome{}, ErrNotImplemented
}

func (s *runtimeHostRebindTestService) GetSMSDeliveryStatus(string) (*messaging.DeliveryStatus, error) {
	return nil, messaging.ErrDeliveryNotFound
}

func (s *runtimeHostRebindTestService) snapshot() (starts, networkChangeCloses, closes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.starts, s.networkChangeCloses, s.closes
}

type runtimeHostIMSReadyTestService struct {
	dispatch eventhost.Dispatcher
	started  chan struct{}
	release  chan struct{}
}

func (s *runtimeHostIMSReadyTestService) Start(context.Context) error {
	close(s.started)
	go func() {
		<-s.release
		s.dispatch.Dispatch(context.Background(), eventhost.IMSRegistered{DevID: "dev-1", IMSI: "001010123456789", Time: time.Now()})
	}()
	return nil
}

func (s *runtimeHostIMSReadyTestService) Close() error {
	select {
	case <-s.release:
	default:
		close(s.release)
	}
	return nil
}

func (s *runtimeHostIMSReadyTestService) SendSMSWithOptions(context.Context, string, string, messaging.SendOptions) (messaging.SendOutcome, error) {
	return messaging.SendOutcome{}, ErrNotImplemented
}

func (s *runtimeHostIMSReadyTestService) GetSMSDeliveryStatus(string) (*messaging.DeliveryStatus, error) {
	return nil, messaging.ErrDeliveryNotFound
}
