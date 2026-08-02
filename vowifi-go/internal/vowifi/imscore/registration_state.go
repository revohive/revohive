package imscore

import "time"

type registrationState struct {
	Registered          bool
	ContactRegistered   bool
	SMSReady            bool
	AssociatedPublicAOR string
	RefreshAt           time.Time
	ExpiresAt           time.Time
	NextAttemptAt       time.Time
	Subscription        registrationEventSubscription
}

func (s *Service) registrationStateSnapshot() registrationState {
	if s == nil {
		return registrationState{}
	}
	s.registrationMu.RLock()
	state := s.registration
	s.registrationMu.RUnlock()
	return state
}

func (s *Service) updateRegistrationState(update func(*registrationState)) (registrationState, registrationState) {
	if s == nil {
		return registrationState{}, registrationState{}
	}
	s.registrationMu.Lock()
	before := s.registration
	after := before
	if update != nil {
		update(&after)
	}
	s.registration = after
	s.registrationMu.Unlock()
	return before, after
}

func (s *Service) resetRegistrationState(clearAssociatedAOR bool) {
	s.updateRegistrationState(func(state *registrationState) {
		state.Registered = false
		state.ContactRegistered = false
		state.SMSReady = false
		state.RefreshAt = time.Time{}
		state.ExpiresAt = time.Time{}
		state.NextAttemptAt = time.Time{}
		state.Subscription = registrationEventSubscription{}
		if clearAssociatedAOR {
			state.AssociatedPublicAOR = ""
		}
	})
}
