package imscore

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func setRegistrationStateForTest(s *Service, registered, contactRegistered, smsReady bool) {
	s.updateRegistrationState(func(state *registrationState) {
		state.Registered = registered
		state.ContactRegistered = contactRegistered
		state.SMSReady = smsReady
	})
}

func TestRegistrationStateSnapshotNeverExposesPartialTransition(t *testing.T) {
	svc := NewService(Config{})
	expiresAt := time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	wg.Add(2)
	invalid := make(chan registrationState, 1)
	go func() {
		defer wg.Done()
		for range 10_000 {
			svc.updateRegistrationState(func(state *registrationState) {
				state.Registered = true
				state.ContactRegistered = true
				state.SMSReady = true
				state.ExpiresAt = expiresAt
			})
			svc.updateRegistrationState(func(state *registrationState) {
				state.Registered = false
				state.ContactRegistered = false
				state.SMSReady = false
				state.ExpiresAt = time.Time{}
			})
		}
	}()
	go func() {
		defer wg.Done()
		for range 10_000 {
			state := svc.registrationStateSnapshot()
			if state.SMSReady && (!state.Registered || !state.ContactRegistered || state.ExpiresAt.IsZero()) {
				select {
				case invalid <- state:
				default:
				}
				return
			}
			if !state.Registered && (state.ContactRegistered || state.SMSReady || !state.ExpiresAt.IsZero()) {
				select {
				case invalid <- state:
				default:
				}
				return
			}
		}
	}()
	wg.Wait()
	select {
	case state := <-invalid:
		t.Fatalf("partial registration state observed: %+v", state)
	default:
	}
}

func TestNotifySMSReadyRequiresRegisteredContact(t *testing.T) {
	svc := NewService(Config{})
	svc.notifySMSReady(nil, "test")
	if svc.registrationStateSnapshot().SMSReady {
		t.Fatal("SMS became ready without IMS registration")
	}
	setRegistrationStateForTest(svc, true, false, false)
	svc.notifySMSReady(nil, "test")
	if svc.registrationStateSnapshot().SMSReady {
		t.Fatal("SMS became ready without a registered Contact")
	}
	setRegistrationStateForTest(svc, true, true, false)
	svc.notifySMSReady(nil, "test")
	if !svc.registrationStateSnapshot().SMSReady {
		t.Fatal("SMS did not become ready with a registered Contact")
	}
}

func TestSubscribeRegistrationRequiresRegisteredContact(t *testing.T) {
	tx := &smsSIPTransport{}
	svc := NewService(Config{
		SIPTransport: tx,
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
	})
	setRegistrationStateForTest(svc, true, false, false)
	if err := svc.SubscribeRegistration(context.Background()); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("SubscribeRegistration() error = %v, want ErrNotRegistered", err)
	}
	if len(tx.requests) != 0 {
		t.Fatalf("SUBSCRIBE sent without a registered Contact: %d requests", len(tx.requests))
	}
}
