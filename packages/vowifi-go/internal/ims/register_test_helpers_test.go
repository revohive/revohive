package ims

import (
	"context"
	"errors"
	"net"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/ipsec3gpp"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	swusim "github.com/iniwex5/vowifi-go/simauth"
)

type fakeAKAProvider struct {
	rand []byte
	autn []byte
	res  swusim.AKAResult
	err  error
}

func (f *fakeAKAProvider) CalculateAKA(rand16, autn16 []byte) (swusim.AKAResult, error) {
	f.rand = append([]byte(nil), rand16...)
	f.autn = append([]byte(nil), autn16...)
	return f.res, f.err
}

type fakeSIPTransport struct {
	challenge         string
	securityServer    string
	securityInstalled func() bool
	authBeforeInstall bool
	requests          []*sip.Request
}

type errorSIPTransport struct {
	err error
}

func (t errorSIPTransport) Do(context.Context, *sip.Request) (*sip.Response, error) {
	return nil, t.err
}

type scriptedAKAProvider struct {
	results []swusim.AKAResult
	errors  []error
	calls   int
}

func (p *scriptedAKAProvider) CalculateAKA(_, _ []byte) (swusim.AKAResult, error) {
	index := p.calls
	p.calls++
	if index >= len(p.results) {
		return swusim.AKAResult{}, errors.New("unexpected AKA calculation")
	}
	var err error
	if index < len(p.errors) {
		err = p.errors[index]
	}
	return p.results[index], err
}

type scriptedRegisterTransport struct {
	requests []*sip.Request
	handle   func(int, *sip.Request) (*sip.Response, error)
	selected []string
}

func (t *scriptedRegisterTransport) Do(_ context.Context, req *sip.Request) (*sip.Response, error) {
	t.requests = append(t.requests, req)
	if t.handle == nil {
		return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
	}
	return t.handle(len(t.requests), req)
}

func (t *scriptedRegisterTransport) SelectRegistrar(_ context.Context, registrar string) error {
	t.selected = append(t.selected, registrar)
	return nil
}

func (f *fakeSIPTransport) Do(_ context.Context, req *sip.Request) (*sip.Response, error) {
	f.requests = append(f.requests, req)
	switch len(f.requests) {
	case 1:
		res := sip.NewResponseFromRequest(req, sip.StatusUnauthorized, "Unauthorized", nil)
		res.AppendHeader(sip.NewHeader("WWW-Authenticate", f.challenge))
		if f.securityServer != "" {
			res.AppendHeader(sip.NewHeader("Security-Server", f.securityServer))
		}
		return res, nil
	default:
		if f.securityInstalled != nil && !f.securityInstalled() {
			f.authBeforeInstall = true
		}
		res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
		res.AppendHeader(sip.NewHeader("P-Associated-URI", `<tel:+12345>`))
		return res, nil
	}
}

type fakeIPSec3GPPInstaller struct {
	policies      []ipsec3gpp.Policy
	cleanupCalled bool
	err           error
}

type fakeIPSec3GPPRekeyer struct {
	tx       SIPTransport
	policies []ipsec3gpp.Policy
	handle   *fakeIPSec3GPPRekey
	handles  []*fakeIPSec3GPPRekey
}

type fakeIPSec3GPPRekey struct {
	tx        SIPTransport
	doCalls   int
	committed bool
	aborted   bool
}

func (f *fakeIPSec3GPPRekeyer) InstallIPSec3GPP(_ context.Context, policy ipsec3gpp.Policy) (func() error, error) {
	f.policies = append(f.policies, policy)
	return func() error { return nil }, nil
}

func (f *fakeIPSec3GPPRekeyer) BeginIPSec3GPPRekey(_ context.Context, policy ipsec3gpp.Policy) (IPSec3GPPRekey, error) {
	f.policies = append(f.policies, policy)
	f.handle = &fakeIPSec3GPPRekey{tx: f.tx}
	f.handles = append(f.handles, f.handle)
	return f.handle, nil
}

func (f *fakeIPSec3GPPRekey) Do(ctx context.Context, req *sip.Request) (*sip.Response, error) {
	f.doCalls++
	return f.tx.Do(ctx, req)
}

func (f *fakeIPSec3GPPRekey) Commit() error {
	f.committed = true
	return nil
}

func (f *fakeIPSec3GPPRekey) Abort() error {
	f.aborted = true
	return nil
}

func (f *fakeIPSec3GPPInstaller) InstallIPSec3GPP(_ context.Context, policy ipsec3gpp.Policy) (func() error, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.policies = append(f.policies, policy)
	return func() error {
		f.cleanupCalled = true
		return nil
	}, nil
}

func (f *fakeIPSec3GPPInstaller) installed() bool {
	return f != nil && len(f.policies) > 0
}

type chanDispatcher struct {
	ch chan eventhost.Event
}

func (d chanDispatcher) Dispatch(_ context.Context, e eventhost.Event) {
	d.ch <- e
}

func netIP(raw string) net.IP {
	return net.ParseIP(raw)
}
