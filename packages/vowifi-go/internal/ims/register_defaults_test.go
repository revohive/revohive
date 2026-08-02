package ims

import (
	"reflect"
	"testing"
)

func TestDefaultSIPMessageConfigIsExplicitAndCarrierNeutral(t *testing.T) {
	cfg := DefaultSIPMessageConfig()
	if cfg.SupportedHeader != defaultRegisterSupportedHeader || cfg.AllowHeader != defaultRegisterAllowHeader ||
		cfg.ICSIRef != defaultRegisterICSIRef || cfg.ContactAccessType != defaultRegisterContactAccessType {
		t.Fatalf("default REGISTER headers/contact = %#v", cfg)
	}
	if cfg.ExpiresSeconds != 3600 || cfg.ContactUserMode != "" || cfg.RegisterRouteMode != "" || cfg.SecAgreeMode != "" {
		t.Fatalf("default REGISTER transaction profile = %#v", cfg)
	}
	if cfg.IncludePANIOnBootstrap || cfg.EnableInitialRejectFallback || cfg.UsePlainDigestPlaceholder {
		t.Fatalf("carrier behavior leaked into default flags = %#v", cfg)
	}
	if cfg.StrictSecurityServerOffer == nil || !*cfg.StrictSecurityServerOffer {
		t.Fatalf("default strict Security-Server policy = %v, want true", cfg.StrictSecurityServerOffer)
	}
	if !reflect.DeepEqual(cfg.ContactParamOrder, defaultRegisterContactParamOrder) ||
		!reflect.DeepEqual(cfg.SecurityClientMechanisms, defaultRegisterSecurityMechanisms) {
		t.Fatalf("default REGISTER lists = %#v", cfg)
	}

	cfg.ContactParamOrder[0] = "mutated"
	cfg.SecurityClientMechanisms[0].Alg = "mutated"
	*cfg.StrictSecurityServerOffer = false
	fresh := DefaultSIPMessageConfig()
	if fresh.ContactParamOrder[0] != "access_type" || fresh.SecurityClientMechanisms[0].Alg != "hmac-md5-96" ||
		fresh.StrictSecurityServerOffer == nil || !*fresh.StrictSecurityServerOffer {
		t.Fatalf("mutating one default config changed a fresh instance: %#v", fresh)
	}
}

func TestCarrierDeltaCanDisableDefaultSecurityAgreement(t *testing.T) {
	cfg := DefaultSIPMessageConfig()
	cfg.SecAgreeMode = "off"
	cfg = normalizeRegisterSIPConfig(cfg)
	if cfg.SupportedHeader != defaultRegisterSupportedHeaderNoSA || len(cfg.SecurityClientMechanisms) != 0 {
		t.Fatalf("disabled security agreement retained derived defaults: %#v", cfg)
	}
}
