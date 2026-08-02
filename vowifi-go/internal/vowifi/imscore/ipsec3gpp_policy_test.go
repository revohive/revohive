package imscore

import (
	"bytes"
	"testing"
)

func TestBuildIPSec3GPPPolicyHonorsStrictSecurityServerOffer(t *testing.T) {
	proposal := securityClientProposal{
		Header: "ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7; spi-s=8; port-c=5062; port-s=5064",
	}
	server := "ipsec-3gpp; alg=hmac-md5-96; ealg=null; spi-c=11; spi-s=22; port-c=5060; port-s=5070"
	auth := AKAChallengeResult{
		CK: bytes.Repeat([]byte{0xa1}, 16),
		IK: bytes.Repeat([]byte{0xb2}, 16),
	}

	t.Run("strict", func(t *testing.T) {
		strict := true
		svc := NewService(Config{SIP: SIPMessageConfig{
			LocalHost:                 "192.0.2.10",
			RemoteAddr:                "198.51.100.20:5060",
			StrictSecurityServerOffer: &strict,
		}})
		if _, err := svc.buildIPSec3GPPPolicy(auth, server, proposal); err == nil {
			t.Fatal("strict policy accepted an unadvertised Security-Server algorithm pair")
		}
	})

	permissive := false
	for _, tc := range []struct {
		name   string
		strict *bool
	}{
		{name: "unset defaults permissive"},
		{name: "explicit permissive", strict: &permissive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewService(Config{SIP: SIPMessageConfig{
				LocalHost:                 "192.0.2.10",
				RemoteAddr:                "198.51.100.20:5060",
				StrictSecurityServerOffer: tc.strict,
			}})
			policy, err := svc.buildIPSec3GPPPolicy(auth, server, proposal)
			if err != nil {
				t.Fatalf("buildIPSec3GPPPolicy: %v", err)
			}
			if policy.FlowC.AuthAlg != "hmac-md5-96" || policy.FlowC.EncAlg != "null" {
				t.Fatalf("flow-c algorithms = %+v", policy.FlowC)
			}
			if policy.FlowC.LocalPort != 5062 || policy.FlowS.LocalPort != 5064 {
				t.Fatalf("policy lost advertised client ports: flow-c=%+v flow-s=%+v", policy.FlowC, policy.FlowS)
			}
		})
	}
}
