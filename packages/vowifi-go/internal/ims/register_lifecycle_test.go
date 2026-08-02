package ims

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	swusim "github.com/iniwex5/vowifi-go/simauth"
)

func TestServiceStartRunsBackgroundRegister(t *testing.T) {
	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes)
	tx := &fakeSIPTransport{
		challenge: `Digest realm="ims.example", nonce="` + nonce + `", algorithm=AKAv1-MD5`,
	}
	events := make(chan eventhost.Event, 4)
	svc := NewService(Config{
		DeviceID:              "dev-1",
		IMSI:                  "001010123456789",
		SIPTransport:          tx,
		SIM:                   &fakeAKAProvider{res: swusim.AKAResult{RES: []byte{0x11, 0x22, 0x33, 0x44}}},
		Dispatch:              chanDispatcher{ch: events},
		RegisterRetryInterval: time.Hour,
		SIP: SIPMessageConfig{
			Domain:       "ims.example",
			LocalHost:    "192.0.2.10",
			SecAgreeMode: "off",
		},
	})
	if err := svc.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		if err := svc.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}()

	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.Type() == eventhost.EventTypeIMSRegistered {
				if !svc.IsRegistered() {
					t.Fatal("IMSRegistered event before service registered")
				}
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for IMSRegistered, requests=%d", len(tx.requests))
		}
	}
}

func TestServiceStartReportsBackgroundRegisterError(t *testing.T) {
	wantErr := errors.New("register failed")
	errs := make(chan error, 1)
	svc := NewService(Config{
		DeviceID:              "dev-1",
		IMSI:                  "001010123456789",
		SIPTransport:          errorSIPTransport{err: wantErr},
		RegisterRetryInterval: time.Hour,
		RegisterErrorHandler: func(err error) {
			errs <- err
		},
		SIP: SIPMessageConfig{
			Domain:    "ims.example",
			LocalHost: "192.0.2.10",
		},
	})
	if err := svc.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		if err := svc.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}()

	select {
	case got := <-errs:
		if !errors.Is(got, wantErr) {
			t.Fatalf("register error = %v, want %v", got, wantErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for register error handler")
	}
}
