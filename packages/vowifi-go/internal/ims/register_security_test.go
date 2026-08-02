package ims

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/ipsec3gpp"
	swusim "github.com/iniwex5/vowifi-go/simauth"
)

func TestServiceRegisterAddsSecurityClientAndVerify(t *testing.T) {
	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes)
	securityServer := "ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=11; spi-s=22; port-c=5070; port-s=5080"
	installer := &fakeIPSec3GPPInstaller{}
	tx := &fakeSIPTransport{
		challenge:         `Digest realm="ims.example", nonce="` + nonce + `", algorithm=AKAv1-MD5`,
		securityServer:    securityServer,
		securityInstalled: installer.installed,
	}
	svc := NewService(Config{
		DeviceID:           "dev-1",
		IMSI:               "001010123456789",
		SIPTransport:       tx,
		IPSec3GPPInstaller: installer,
		SIM: &fakeAKAProvider{res: swusim.AKAResult{
			RES: []byte{0x11, 0x22, 0x33, 0x44},
			CK:  bytes.Repeat([]byte{0xa1}, 16),
			IK:  bytes.Repeat([]byte{0xb2}, 16),
		}},
		SIP: SIPMessageConfig{
			Domain:              "ims.example",
			LocalHost:           "192.0.2.10",
			LocalPort:           53520,
			RemoteAddr:          "198.51.100.20:5060",
			SecAgreeMode:        "required",
			SecurityClientSPI:   7,
			SecurityClientSPIs:  8,
			SecurityClientPort:  5062,
			SecurityClientPortS: 5064,
			SecurityClientMechanisms: []SecurityMechanism{{
				Alg:  "hmac-sha-1-96",
				EAlg: "aes-cbc",
				Prot: "esp",
				Mode: "trans",
			}},
		},
	})

	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if len(tx.requests) != 2 {
		t.Fatalf("requests=%d", len(tx.requests))
	}
	securityClient := tx.requests[0].GetHeader("Security-Client")
	if securityClient == nil {
		t.Fatal("initial REGISTER missing Security-Client")
	}
	wantClient := "ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7; spi-s=8; port-c=5062; port-s=5064"
	if securityClient.Value() != wantClient {
		t.Fatalf("Security-Client=%q want %q", securityClient.Value(), wantClient)
	}
	securityVerify := tx.requests[1].GetHeader("Security-Verify")
	if securityVerify == nil || securityVerify.Value() != securityServer {
		t.Fatalf("Security-Verify=%v want %q", securityVerify, securityServer)
	}
	if !strings.EqualFold(tx.requests[1].Transport(), "tcp") {
		t.Fatalf("authenticated REGISTER transport=%q", tx.requests[1].Transport())
	}
	if via := tx.requests[1].Via(); via == nil || !strings.EqualFold(via.Transport, "tcp") || via.Port != 53520 {
		t.Fatalf("authenticated REGISTER Via=%v", via)
	} else if value, ok := via.Params.Get("keep"); !ok || value != "" {
		t.Fatalf("authenticated REGISTER Via keep=%q present=%t", value, ok)
	}
	if via := tx.requests[0].Via(); via != nil && via.Params.Has("keep") {
		t.Fatalf("UDP bootstrap REGISTER unexpectedly advertises Via keep: %v", via)
	}
	if wire := tx.requests[1].String(); !strings.Contains(wire, "192.0.2.10:5064;transport=tcp") {
		t.Fatalf("authenticated REGISTER Contact did not switch to protected server port:\n%s", wire)
	}
	if tx.authBeforeInstall {
		t.Fatal("auth REGISTER was sent before IPSec3GPP installer completed")
	}
	if len(installer.policies) != 1 {
		t.Fatalf("installed policies=%d", len(installer.policies))
	}
	policy := installer.policies[0]
	if !policy.LocalIP.Equal(netIP("192.0.2.10")) || !policy.RemoteIP.Equal(netIP("198.51.100.20")) {
		t.Fatalf("policy IPs local=%v remote=%v", policy.LocalIP, policy.RemoteIP)
	}
	if policy.FlowC.InboundSPI != 7 || policy.FlowC.OutboundSPI != 22 || policy.FlowC.LocalPort != 5062 || policy.FlowC.RemotePort != 5080 {
		t.Fatalf("flow-c = %+v", policy.FlowC)
	}
	if policy.FlowS.InboundSPI != 8 || policy.FlowS.OutboundSPI != 11 || policy.FlowS.LocalPort != 5064 || policy.FlowS.RemotePort != 5070 {
		t.Fatalf("flow-s = %+v", policy.FlowS)
	}
	authKey, encKey, err := ipsec3gpp.DeriveSecureChannelKeys(policy.FlowC.CK, policy.FlowC.IK, policy.FlowC.AuthAlg, policy.FlowC.EncAlg)
	if err != nil {
		t.Fatalf("DeriveSecureChannelKeys: %v", err)
	}
	if len(authKey) != 20 || !bytes.Equal(authKey[:16], bytes.Repeat([]byte{0xb2}, 16)) {
		t.Fatalf("auth key = % x", authKey)
	}
	if !bytes.Equal(encKey, bytes.Repeat([]byte{0xa1}, 16)) {
		t.Fatalf("enc key = % x", encKey)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !installer.cleanupCalled {
		t.Fatal("IPSec3GPP cleanup was not called")
	}
}

func TestServiceRegisterAcceptsO2SecurityServerWithoutEAlg(t *testing.T) {
	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes)
	securityServer := "ipsec-3gpp;q=0.088;alg=hmac-md5-96;mod=trans;spi-c=216257132;spi-s=205126791;port-c=6056;port-s=6060"
	installer := &fakeIPSec3GPPInstaller{}
	tx := &fakeSIPTransport{
		challenge:         `Digest algorithm=AKAv1-MD5,realm="epc.mnc007.mcc262.3gppnetwork.org",nonce="` + nonce + `"`,
		securityServer:    securityServer,
		securityInstalled: installer.installed,
	}
	svc := NewService(Config{
		DeviceID:           "wwan0",
		IMSI:               "262036015762730",
		SIPTransport:       tx,
		IPSec3GPPInstaller: installer,
		SIM: &fakeAKAProvider{res: swusim.AKAResult{
			RES: []byte{0x11, 0x22, 0x33, 0x44},
			CK:  bytes.Repeat([]byte{0xa1}, 16),
			IK:  bytes.Repeat([]byte{0xb2}, 16),
		}},
		SIP: SIPMessageConfig{
			Domain:                   "ims.mnc003.mcc262.3gppnetwork.org",
			MCC:                      "262",
			PrivateIdentity:          "262036015762730@ims.mnc003.mcc262.3gppnetwork.org",
			LocalHost:                "2001:db8::10",
			LocalPort:                50667,
			RemoteAddr:               "[2001:db8::20]:5060",
			SecAgreeMode:             "required",
			IncludePANIAuthenticated: true,
			SecurityClientSPI:        4016352514,
			SecurityClientSPIs:       3228772543,
			SecurityClientPort:       61664,
			SecurityClientPortS:      56991,
		},
	})

	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if len(tx.requests) != 2 {
		t.Fatalf("requests=%d", len(tx.requests))
	}
	initialCallID := tx.requests[0].CallID()
	authCallID := tx.requests[1].CallID()
	if initialCallID == nil || authCallID == nil || initialCallID.Value() != authCallID.Value() {
		t.Fatalf("REGISTER Call-ID changed across challenge: initial=%v auth=%v", initialCallID, authCallID)
	}
	initialFrom := tx.requests[0].From()
	authFrom := tx.requests[1].From()
	if initialFrom == nil || authFrom == nil {
		t.Fatalf("REGISTER From missing across challenge: initial=%v auth=%v", initialFrom, authFrom)
	}
	initialTag, initialTagOK := initialFrom.Params.Get("tag")
	authTag, authTagOK := authFrom.Params.Get("tag")
	if !initialTagOK || !authTagOK || initialTag != authTag {
		t.Fatalf("REGISTER From tag changed across challenge: initial=%q auth=%q", initialTag, authTag)
	}
	if initialCSeq := tx.requests[0].CSeq(); initialCSeq == nil || initialCSeq.SeqNo != 1 {
		t.Fatalf("initial REGISTER CSeq=%v", initialCSeq)
	}
	if authCSeq := tx.requests[1].CSeq(); authCSeq == nil || authCSeq.SeqNo != 2 {
		t.Fatalf("authenticated REGISTER CSeq=%v", authCSeq)
	}
	if initial := tx.requests[0].GetHeader("Security-Client"); initial == nil || !strings.Contains(initial.Value(), "alg=hmac-md5-96; ealg=null") {
		t.Fatalf("initial Security-Client=%v", initial)
	}
	verify := tx.requests[1].GetHeader("Security-Verify")
	if verify == nil || verify.Value() != securityServer {
		t.Fatalf("Security-Verify=%v want raw %q", verify, securityServer)
	}
	auth := tx.requests[1].GetHeader("Authorization")
	if auth == nil || ParseDigestChallenge(auth.Value())["realm"] != "epc.mnc007.mcc262.3gppnetwork.org" {
		t.Fatalf("Authorization=%v", auth)
	}
	authenticatedAuthorization := auth.Value()
	if len(installer.policies) != 1 {
		t.Fatalf("installed policies=%d", len(installer.policies))
	}
	policy := installer.policies[0]
	if policy.FlowC.AuthAlg != "hmac-md5-96" || policy.FlowC.EncAlg != "null" {
		t.Fatalf("flow-c algorithms = %+v", policy.FlowC)
	}
	if policy.FlowC.LocalPort != 61664 || policy.FlowC.RemotePort != 6060 || policy.FlowS.LocalPort != 56991 || policy.FlowS.RemotePort != 6056 {
		t.Fatalf("policy ports flow-c=%+v flow-s=%+v", policy.FlowC, policy.FlowS)
	}
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("refresh Register: %v", err)
	}
	if len(tx.requests) != 3 {
		t.Fatalf("requests after refresh=%d", len(tx.requests))
	}
	refresh := tx.requests[2]
	if refreshCallID := refresh.CallID(); refreshCallID == nil || refreshCallID.Value() != initialCallID.Value() {
		t.Fatalf("refresh REGISTER Call-ID=%v want %q", refreshCallID, initialCallID.Value())
	}
	refreshFrom := refresh.From()
	if refreshFrom == nil {
		t.Fatal("refresh REGISTER From missing")
	}
	if refreshTag, ok := refreshFrom.Params.Get("tag"); !ok || refreshTag != initialTag {
		t.Fatalf("refresh REGISTER From tag=%q present=%t want %q", refreshTag, ok, initialTag)
	}
	if refreshCSeq := refresh.CSeq(); refreshCSeq == nil || refreshCSeq.SeqNo != 3 {
		t.Fatalf("refresh REGISTER CSeq=%v", refreshCSeq)
	}
	if auth := refresh.GetHeader("Authorization"); auth == nil || auth.Value() != authenticatedAuthorization {
		t.Fatalf("refresh REGISTER Authorization=%v want last successful AKA authorization", auth)
	}
	if pani := refresh.GetHeader("P-Access-Network-Info"); pani == nil || pani.Value() != "IEEE-802.11;country=DE" {
		t.Fatalf("refresh REGISTER PANI=%v", pani)
	}
	refreshSecurity := refresh.GetHeader("Security-Client")
	if refreshSecurity == nil {
		t.Fatal("refresh REGISTER missing Security-Client")
	}
	refreshOffers, err := ipsec3gpp.ParseSecurityMechanisms(refreshSecurity.Value())
	if err != nil || len(refreshOffers) == 0 {
		t.Fatalf("refresh Security-Client=%v err=%v", refreshOffers, err)
	}
	if refreshOffers[0].PortS != policy.LocalPortS || refreshOffers[0].PortC == policy.LocalPortC || refreshOffers[0].SPIc == policy.FlowC.InboundSPI || refreshOffers[0].SPIs == policy.FlowS.InboundSPI {
		t.Fatalf("refresh Security-Client did not keep port-s and rotate port-c/SPIs: %+v old=%+v", refreshOffers[0], policy)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := svc.GetSecurityVerify(); got != "" {
		t.Fatalf("Security-Verify retained after close: %q", got)
	}
}

func TestServiceRefreshHandlesFreshAKAChallengeWithoutBootstrapDigest(t *testing.T) {
	initialNonce := lifecycleAKANonce(0x10)
	refreshNonce := lifecycleAKANonce(0x40)
	tx := &scriptedRegisterTransport{}
	tx.handle = func(index int, req *sip.Request) (*sip.Response, error) {
		switch index {
		case 1:
			return lifecycleREGISTERChallenge(req, initialNonce), nil
		case 2:
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		case 3:
			auth := req.GetHeader("Authorization")
			if auth == nil || ParseDigestChallenge(auth.Value())["nonce"] != initialNonce {
				return sip.NewResponseFromRequest(req, sip.StatusServiceUnavailable, "cached digest missing", nil), nil
			}
			res := sip.NewResponseFromRequest(req, sip.StatusUnauthorized, "Unauthorized", nil)
			res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="ims.example", nonce="`+refreshNonce+`", algorithm=AKAv1-MD5`))
			return res, nil
		case 4:
			auth := req.GetHeader("Authorization")
			fields := map[string]string{}
			if auth != nil {
				fields = ParseDigestChallenge(auth.Value())
			}
			if fields["nonce"] != refreshNonce || fields["response"] == "" {
				return nil, errors.New("refresh challenge response is missing")
			}
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		default:
			return nil, errors.New("unexpected REGISTER transaction")
		}
	}
	svc := NewService(Config{
		IMSI:         "001010123456789",
		SIPTransport: tx,
		SIM:          &fakeAKAProvider{res: swusim.AKAResult{RES: []byte{0x11, 0x22, 0x33, 0x44}}},
		SIP: SIPMessageConfig{
			Domain: "ims.example", MCC: "262", LocalHost: "192.0.2.10", Transport: "tcp",
			SecAgreeMode: "off", IncludePANIAuthenticated: true,
		},
	})
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("initial Register: %v", err)
	}
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("refresh Register: %v", err)
	}
	if len(tx.requests) != 4 {
		t.Fatalf("REGISTER requests=%d want 4", len(tx.requests))
	}
	refresh := tx.requests[2]
	initialAuth := tx.requests[1].GetHeader("Authorization")
	refreshAuth := refresh.GetHeader("Authorization")
	if initialAuth == nil || refreshAuth == nil || refreshAuth.Value() != initialAuth.Value() {
		t.Fatalf("refresh first leg did not reuse last successful AKA authorization:\n%s", refresh.String())
	}
	if pani := refresh.GetHeader("P-Access-Network-Info"); pani == nil {
		t.Fatalf("refresh first leg is missing PANI:\n%s", refresh.String())
	}
}

func TestServiceRefreshStagesAndCommitsAuthenticatedIPSecRekey(t *testing.T) {
	oldSecurity := "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=11;spi-s=22;port-c=5070;port-s=5080"
	newSecurity := "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=33;spi-s=44;port-c=5071;port-s=5080"
	tx := &scriptedRegisterTransport{}
	tx.handle = func(index int, req *sip.Request) (*sip.Response, error) {
		switch index {
		case 1:
			res := lifecycleREGISTERChallenge(req, lifecycleAKANonce(0x20))
			res.AppendHeader(sip.NewHeader("Security-Server", newSecurity))
			return res, nil
		case 2:
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		default:
			return nil, errors.New("unexpected REGISTER transaction")
		}
	}
	rekeyer := &fakeIPSec3GPPRekeyer{tx: tx}
	svc := NewService(Config{
		IMSI: "001010123456789", SIPTransport: tx, IPSec3GPPInstaller: rekeyer,
		SIM: &fakeAKAProvider{res: swusim.AKAResult{
			RES: []byte{0x11, 0x22, 0x33, 0x44},
			CK:  bytes.Repeat([]byte{0xa1}, 16),
			IK:  bytes.Repeat([]byte{0xb2}, 16),
		}},
		SIP: SIPMessageConfig{
			Domain: "ims.example", LocalHost: "192.0.2.10", RemoteAddr: "192.0.2.20:5060", Transport: "tcp",
			SecurityClientMechanisms: []SecurityMechanism{{Alg: "hmac-sha-1-96", EAlg: "null"}},
		},
	})
	setRegistrationStateForTest(svc, true, true, false)
	svc.storeRegisterAuthorization(`Digest username="001010123456789@ims.example",realm="ims.example",nonce="old",uri="sip:ims.example",response="old-response",algorithm=AKAv1-MD5`, false)
	svc.securityInstallMu.Lock()
	svc.ipsec3gppInstalled = true
	svc.securityVerifyHeader = oldSecurity
	svc.protectedRoute = protectedSIPRoute{RemoteIP: "192.0.2.20", LocalPortC: 5062, LocalPortS: 5064, RemotePortS: 5080}
	svc.securityInstallMu.Unlock()
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if len(tx.requests) != 2 {
		t.Fatalf("REGISTER requests=%d want 2", len(tx.requests))
	}
	firstAuthorization := tx.requests[0].GetHeader("Authorization")
	if firstAuthorization == nil || ParseDigestChallenge(firstAuthorization.Value())["nonce"] != "old" {
		t.Fatalf("refresh did not carry cached AKA authorization: %v", firstAuthorization)
	}
	firstSecurity := tx.requests[0].GetHeader("Security-Client")
	secondSecurity := tx.requests[1].GetHeader("Security-Client")
	if firstSecurity == nil || secondSecurity == nil || firstSecurity.Value() != secondSecurity.Value() {
		t.Fatalf("rekey Security-Client changed across challenge: first=%v second=%v", firstSecurity, secondSecurity)
	}
	if verify := tx.requests[1].GetHeader("Security-Verify"); verify == nil || verify.Value() != newSecurity {
		t.Fatalf("authenticated re-registration Security-Verify=%v want %q", verify, newSecurity)
	}
	if rekeyer.handle == nil || !rekeyer.handle.committed || rekeyer.handle.aborted {
		t.Fatalf("rekey handle=%+v", rekeyer.handle)
	}
	if len(rekeyer.policies) != 1 {
		t.Fatalf("rekey policies=%d", len(rekeyer.policies))
	}
	policy := rekeyer.policies[0]
	if policy.LocalPortS != 5064 || policy.LocalPortC == 5062 || policy.RemotePortS != 5080 || policy.RemotePortC != 5071 {
		t.Fatalf("rekey policy=%+v", policy)
	}
	if got := svc.GetSecurityVerify(); got != newSecurity {
		t.Fatalf("Security-Verify=%q want %q", got, newSecurity)
	}
	active, ok := svc.protectedSIPRoute()
	if !ok || active.LocalPortC != policy.LocalPortC || active.LocalPortS != 5064 {
		t.Fatalf("active protected route=%+v installed=%t", active, ok)
	}
}

func TestServiceRefreshAbortsIncompleteRekeyBeforeAUTS(t *testing.T) {
	oldSecurity := "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=11;spi-s=22;port-c=5070;port-s=5080"
	firstSecurity := "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=33;spi-s=44;port-c=5071;port-s=5080"
	finalSecurity := "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;spi-c=55;spi-s=66;port-c=5072;port-s=5080"
	nonces := []string{lifecycleAKANonce(0x10), lifecycleAKANonce(0x30), lifecycleAKANonce(0x50)}
	tx := &scriptedRegisterTransport{}
	tx.handle = func(index int, req *sip.Request) (*sip.Response, error) {
		challenge := func(nonce, security string) *sip.Response {
			res := lifecycleREGISTERChallenge(req, nonce)
			res.AppendHeader(sip.NewHeader("Security-Server", security))
			return res
		}
		switch index {
		case 1:
			return challenge(nonces[0], firstSecurity), nil
		case 2:
			auth := req.GetHeader("Authorization")
			if auth == nil || ParseDigestChallenge(auth.Value())["response"] == "" {
				return nil, errors.New("first rekey AKA response is missing")
			}
			return challenge(nonces[1], firstSecurity), nil
		case 3:
			auth := req.GetHeader("Authorization")
			if auth == nil || ParseDigestChallenge(auth.Value())["auts"] == "" {
				return nil, errors.New("AUTS response is missing")
			}
			return challenge(nonces[2], finalSecurity), nil
		case 4:
			auth := req.GetHeader("Authorization")
			if auth == nil || ParseDigestChallenge(auth.Value())["response"] == "" {
				return nil, errors.New("final rekey AKA response is missing")
			}
			return sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil), nil
		default:
			return nil, errors.New("unexpected REGISTER transaction")
		}
	}
	sim := &scriptedAKAProvider{
		results: []swusim.AKAResult{
			{RES: []byte{0x11, 0x22, 0x33, 0x44}, CK: bytes.Repeat([]byte{0xa1}, 16), IK: bytes.Repeat([]byte{0xb1}, 16)},
			{AUTS: bytes.Repeat([]byte{0xa5}, 14)},
			{RES: []byte{0x55, 0x66, 0x77, 0x88}, CK: bytes.Repeat([]byte{0xa2}, 16), IK: bytes.Repeat([]byte{0xb2}, 16)},
		},
		errors: []error{nil, swusim.ErrSyncFailure, nil},
	}
	rekeyer := &fakeIPSec3GPPRekeyer{tx: tx}
	svc := NewService(Config{
		IMSI: "001010123456789", SIPTransport: tx, IPSec3GPPInstaller: rekeyer, SIM: sim,
		SIP: SIPMessageConfig{
			Domain: "ims.example", LocalHost: "192.0.2.10", RemoteAddr: "192.0.2.20:5060", Transport: "tcp",
			SecurityClientMechanisms: []SecurityMechanism{{Alg: "hmac-sha-1-96", EAlg: "null"}},
		},
	})
	setRegistrationStateForTest(svc, true, true, false)
	svc.storeRegisterAuthorization(`Digest username="001010123456789@ims.example",realm="ims.example",nonce="old",uri="sip:ims.example",response="old-response",algorithm=AKAv1-MD5`, false)
	svc.securityInstallMu.Lock()
	svc.ipsec3gppInstalled = true
	svc.securityVerifyHeader = oldSecurity
	svc.protectedRoute = protectedSIPRoute{RemoteIP: "192.0.2.20", LocalPortC: 5062, LocalPortS: 5064, RemotePortS: 5080}
	svc.activeSecurityClient = securityClientProposal{SPIc: 77, SPIs: 88, PortC: 5062, PortS: 5064}
	svc.securityInstallMu.Unlock()

	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if len(tx.requests) != 4 || sim.calls != 3 {
		t.Fatalf("REGISTER requests=%d AKA calls=%d", len(tx.requests), sim.calls)
	}
	if len(rekeyer.handles) != 2 {
		t.Fatalf("rekey generations=%d want 2", len(rekeyer.handles))
	}
	first, final := rekeyer.handles[0], rekeyer.handles[1]
	if first.doCalls != 1 || !first.aborted || first.committed {
		t.Fatalf("incomplete rekey=%+v", first)
	}
	if final.doCalls != 1 || final.aborted || !final.committed {
		t.Fatalf("final rekey=%+v", final)
	}
	if got := svc.GetSecurityVerify(); got != finalSecurity {
		t.Fatalf("Security-Verify=%q want %q", got, finalSecurity)
	}
}

func TestServiceRegisterDoesNotRetainSecurityVerifyAfterInstallFailure(t *testing.T) {
	nonceBytes := make([]byte, 32)
	for i := range nonceBytes {
		nonceBytes[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes)
	securityServer := "ipsec-3gpp;alg=hmac-md5-96;spi-c=11;spi-s=22;port-c=5070;port-s=5080"
	installErr := errors.New("install failed")
	installer := &fakeIPSec3GPPInstaller{err: installErr}
	tx := &fakeSIPTransport{
		challenge:      `Digest realm="ims.example", nonce="` + nonce + `", algorithm=AKAv1-MD5`,
		securityServer: securityServer,
	}
	svc := NewService(Config{
		DeviceID:           "dev-1",
		IMSI:               "001010123456789",
		SIPTransport:       tx,
		IPSec3GPPInstaller: installer,
		SIM: &fakeAKAProvider{res: swusim.AKAResult{
			RES: []byte{0x11, 0x22, 0x33, 0x44},
			CK:  bytes.Repeat([]byte{0xa1}, 16),
			IK:  bytes.Repeat([]byte{0xb2}, 16),
		}},
		SIP: SIPMessageConfig{
			Domain:              "ims.example",
			LocalHost:           "192.0.2.10",
			LocalPort:           53520,
			RemoteAddr:          "198.51.100.20:5060",
			SecAgreeMode:        "required",
			SecurityClientSPI:   7,
			SecurityClientSPIs:  8,
			SecurityClientPort:  5062,
			SecurityClientPortS: 5064,
		},
	})

	if err := svc.Register(context.Background()); !errors.Is(err, installErr) {
		t.Fatalf("Register error=%v want %v", err, installErr)
	}
	if got := svc.GetSecurityVerify(); got != "" {
		t.Fatalf("Security-Verify retained after failed install: %q", got)
	}
	installer.err = nil
	tx.requests = nil
	tx.securityInstalled = installer.installed
	if err := svc.Register(context.Background()); err != nil {
		t.Fatalf("retry Register: %v", err)
	}
	if len(tx.requests) != 2 {
		t.Fatalf("retry requests=%d", len(tx.requests))
	}
	if verify := tx.requests[0].GetHeader("Security-Verify"); verify != nil {
		t.Fatalf("retry bootstrap REGISTER retained Security-Verify: %v", verify)
	}
	if verify := tx.requests[1].GetHeader("Security-Verify"); verify == nil || verify.Value() != securityServer {
		t.Fatalf("retry authenticated Security-Verify=%v want %q", verify, securityServer)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
