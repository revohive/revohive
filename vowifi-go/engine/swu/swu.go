package swu

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

const DataplaneModeUserspace = "userspace"

var ErrNotImplemented = errors.New("vowifi-go swu: not implemented")

type NegotiationError struct {
	Reason string
}

func (e *NegotiationError) Error() string {
	if e == nil || e.Reason == "" {
		return "swu negotiation failed"
	}
	return "swu negotiation failed: " + e.Reason
}

type Session struct {
	mu     sync.RWMutex
	oldIP  string
	newIP  string
	closed bool
}

func (s *Session) UpdateAddresses(oldIP, newIP string) error {
	if s == nil {
		return ErrNotImplemented
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return context.Canceled
	}
	s.oldIP = oldIP
	s.newIP = newIP
	return ErrNotImplemented
}

func (s *Session) DPDProbe(context.Context) error {
	return ErrNotImplemented
}

func (s *Session) StartDPD(context.Context) error {
	return ErrNotImplemented
}

type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*Session
}

func NewSessionManager() *SessionManager {
	return &SessionManager{sessions: make(map[string]*Session)}
}

func (m *SessionManager) Start(context.Context) error {
	return ErrNotImplemented
}

func (m *SessionManager) Stop() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if s != nil {
			s.closed = true
		}
	}
	return nil
}

func (m *SessionManager) Get(id string) *Session {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sessions[id]
}

func Unsupported(feature string) error {
	if feature == "" {
		return ErrNotImplemented
	}
	return fmt.Errorf("%s: %w", feature, ErrNotImplemented)
}
