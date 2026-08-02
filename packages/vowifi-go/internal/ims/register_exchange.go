package ims

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/emiago/sipgo/sip"
	swusim "github.com/iniwex5/vowifi-go/simauth"
	"go.uber.org/zap"
)

type AKAChallengeInput struct {
	Username  string
	Realm     string
	Method    string
	URI       string
	SIM       swusim.AKAProvider
	NewCNonce func() (string, error)
}

type AKAChallengeResult struct {
	Authorization string
	Realm         string
	Nonce         string
	Algorithm     string
	QOP           string
	NC            string
	CNonce        string
	RAND          []byte
	AUTN          []byte
	RES           []byte
	CK            []byte
	IK            []byte
	AUTS          []byte
	SyncFailure   bool
}

type registerOperation uint8

var ErrRegisterAuthorizationUnavailable = errors.New("IMS REGISTER reusable AKA authorization unavailable")

const (
	registerInitial registerOperation = iota
	registerRefresh
	registerDeregister
	maxRegisterAuthRounds = 4
)

func (op registerOperation) String() string {
	switch op {
	case registerRefresh:
		return "refresh"
	case registerDeregister:
		return "deregister"
	default:
		return "initial"
	}
}

func (op registerOperation) expires(s *Service) int {
	if op == registerDeregister {
		return 0
	}
	return s.requestedRegisterExpires()
}

func (s *Service) requestedRegisterExpires() int {
	if s == nil {
		return 0
	}
	expires := s.expiresSeconds
	if minimum := int(s.registerMinExpires.Load()); minimum > expires {
		expires = minimum
	}
	return expires
}

// RegisterResponseError preserves the SIP failure metadata needed by the
// lifecycle scheduler. Callers can use errors.As without parsing log text.
type RegisterResponseError struct {
	Operation  string
	StatusCode int
	Reason     string
	RetryAfter time.Duration
	MinExpires int
	Response   *sip.Response
	Detail     string
	Cause      error
}

type RegisterTransportError struct {
	Operation string
	Err       error
}

func (e *RegisterTransportError) Error() string {
	if e == nil || e.Err == nil {
		return "IMS REGISTER transport failed"
	}
	return fmt.Sprintf("IMS REGISTER %s transport failed: %v", e.Operation, e.Err)
}

func (e *RegisterTransportError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func (e *RegisterResponseError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func (e *RegisterResponseError) Error() string {
	if e == nil {
		return "IMS REGISTER failed"
	}
	detail := strings.TrimSpace(e.Detail)
	if detail != "" {
		detail = ": " + detail
	}
	return fmt.Sprintf("IMS REGISTER %s failed: %d %s%s", e.Operation, e.StatusCode, strings.TrimSpace(e.Reason), detail)
}

func newRegisterResponseError(op registerOperation, res *sip.Response, detail string) *RegisterResponseError {
	err := &RegisterResponseError{Operation: op.String(), Response: res, Detail: strings.TrimSpace(detail)}
	if res == nil {
		return err
	}
	err.StatusCode = res.StatusCode
	err.Reason = strings.TrimSpace(res.Reason)
	err.RetryAfter, err.MinExpires = parseRegisterRetryHintsFromResponse(res)
	return err
}

func (s *Service) Register(ctx context.Context) error {
	if s == nil {
		return ErrNotRegistered
	}
	if s.closing.Load() || s.reconnectTriggering.Load() {
		return ErrNotRegistered
	}
	s.registerMu.Lock()
	defer s.registerMu.Unlock()
	op := registerInitial
	previousKeepalive := sipKeepalivePolicy{}
	if s.registrationStateSnapshot().ContactRegistered {
		op = registerRefresh
		previousKeepalive = s.currentSIPKeepalivePolicy()
		// RFC 6223 requires a registration keep-alive to be renegotiated by
		// every refresh. Stop the previous schedule as soon as refresh begins.
		s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
	}
	res, err := s.exchangeREGISTER(ctx, op)
	if err != nil {
		if previousKeepalive.enabled() && !s.closing.Load() && !s.reconnectTriggering.Load() {
			s.setSIPKeepalivePolicy(previousKeepalive)
		}
		return err
	}
	if s.closing.Load() || s.reconnectTriggering.Load() {
		return ErrNotRegistered
	}
	s.acceptREGISTER200(ctx, res)
	return nil
}

func (s *Service) deregister(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.registerMu.Lock()
	defer s.registerMu.Unlock()
	if !s.registrationStateSnapshot().ContactRegistered {
		return nil
	}
	s.setSIPKeepalivePolicy(sipKeepalivePolicy{})
	res, err := s.exchangeREGISTER(ctx, registerDeregister)
	if err != nil {
		return err
	}
	s.resetRegistrationState(false)
	s.clearRegisterAuthorization()
	s.logger.Info("IMS 主动去注册成功",
		zap.String("trace_id", s.traceID),
		zap.String("device_id", s.deviceID),
		zap.Int("code", res.StatusCode),
	)
	return nil
}

func (s *Service) exchangeREGISTER(ctx context.Context, op registerOperation) (*sip.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s.sipTx == nil {
		return nil, ErrNoSIPTransport
	}

	proposal, err := s.newRegisterSecurityProposal(op)
	if err != nil {
		return nil, err
	}
	authorization := ""
	proxyAuthorization := false
	authorizationReusable := false
	if op != registerInitial {
		authorization, proxyAuthorization = s.currentRegisterAuthorization()
		if strings.TrimSpace(authorization) == "" {
			return nil, ErrRegisterAuthorizationUnavailable
		}
		authorizationReusable = true
	}
	securityServerHeader := ""
	authRounds := 0
	var rekey *pendingIPSec3GPPRekey
	committed := false
	defer func() {
		if rekey != nil && !committed {
			_ = rekey.Abort()
		}
	}()
	for {
		cseq := s.nextRegisterCSeq()
		req, err := s.buildREGISTERForOperationWithProposal(op, authorization, cseq, proposal, securityServerHeader)
		if err != nil {
			return nil, err
		}
		if proxyAuthorization && authorization != "" {
			req.RemoveHeader("Authorization")
			req.AppendHeader(sip.NewHeader("Proxy-Authorization", authorization))
		}
		authenticated := authorization != ""
		s.logREGISTERRequest(op, cseq, authenticated, req)
		startedAt := time.Now()
		tx := s.sipTx
		if rekey != nil {
			tx = rekey
		}
		res, err := tx.Do(ctx, req)
		if err != nil {
			s.logREGISTERError(op, cseq, authenticated, err, time.Since(startedAt))
			return nil, &RegisterTransportError{Operation: op.String(), Err: err}
		}
		if res == nil {
			return nil, &RegisterTransportError{Operation: op.String(), Err: errors.New("empty SIP response")}
		}
		s.logREGISTERResponse(op, cseq, authenticated, res, time.Since(startedAt))
		if res.IsSuccess() {
			if rekey != nil {
				if err := s.commitIPSec3GPPRekey(rekey); err != nil {
					return res, err
				}
				committed = true
			}
			if authorizationReusable {
				s.storeRegisterAuthorization(authorization, proxyAuthorization)
			}
			s.logREGISTERSuccess(op, res)
			return res, nil
		}
		if res.StatusCode != sip.StatusUnauthorized && res.StatusCode != sip.StatusProxyAuthRequired {
			return res, newRegisterResponseError(op, res, "")
		}
		if authRounds >= maxRegisterAuthRounds {
			return res, newRegisterResponseError(op, res, "authentication challenge rounds exceeded")
		}

		authHeaderName, challenge := authenticationChallenge(res)
		if challenge == "" {
			return res, newRegisterResponseError(op, res, "missing auth header in 401/407")
		}
		if header := securityVerifyHeaderValue(res); header != "" {
			securityServerHeader = header
		}
		s.logREGISTERChallenge(op, cseq, authHeaderName, res)
		auth, err := ProcessAKAChallenge(challenge, AKAChallengeInput{
			Username: s.privateIdentityUser(),
			Realm:    s.registerRealm(),
			Method:   string(sip.REGISTER),
			URI:      req.Recipient.String(),
			SIM:      s.sim,
		})
		if err != nil {
			return res, err
		}
		// AUTS has no CK/IK. Discard any incomplete generation and send it on
		// the current old path, then create new SAs only after a normal AKA
		// result from the next challenge.
		if auth.SyncFailure {
			if rekey != nil {
				if err := rekey.Abort(); err != nil {
					return res, err
				}
				rekey = nil
			}
		} else {
			if op == registerInitial {
				if err := s.installIPSec3GPPForProposal(ctx, auth, securityServerHeader, proposal); err != nil {
					return res, err
				}
			} else if s.secAgreeEnabled() {
				if rekey != nil {
					if err := rekey.Abort(); err != nil {
						return res, err
					}
					rekey = nil
				}
				rekey, err = s.beginIPSec3GPPRekey(ctx, auth, securityServerHeader, proposal)
				if err != nil {
					return res, err
				}
			}
		}
		authorization = auth.Authorization
		proxyAuthorization = authHeaderName == "Proxy-Authenticate"
		authorizationReusable = !auth.SyncFailure
		authRounds++
	}
}

func (s *Service) currentRegisterAuthorization() (string, bool) {
	if s == nil {
		return "", false
	}
	s.registerAuthMu.RLock()
	defer s.registerAuthMu.RUnlock()
	return strings.TrimSpace(s.registerAuthorization), s.registerAuthorizationProxy
}

func (s *Service) storeRegisterAuthorization(value string, proxy bool) {
	if s == nil || strings.TrimSpace(value) == "" {
		return
	}
	s.registerAuthMu.Lock()
	s.registerAuthorization = strings.TrimSpace(value)
	s.registerAuthorizationProxy = proxy
	s.registerAuthMu.Unlock()
}

func (s *Service) clearRegisterAuthorization() {
	if s == nil {
		return
	}
	s.registerAuthMu.Lock()
	s.registerAuthorization = ""
	s.registerAuthorizationProxy = false
	s.registerAuthMu.Unlock()
}
