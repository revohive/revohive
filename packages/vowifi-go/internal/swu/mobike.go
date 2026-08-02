package swu

import (
	"context"
)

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
	return nil
}
