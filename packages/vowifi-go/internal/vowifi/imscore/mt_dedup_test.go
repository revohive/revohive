package imscore

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/smscodec"
)

func TestBuildMTSMSFingerprintUsesProtocolIdentityAndSecondPrecision(t *testing.T) {
	at := time.Date(2026, 7, 12, 1, 2, 3, 900_000_000, time.FixedZone("test", 2*60*60))
	base := buildMTSMSFingerprint(
		" Dev-1 ", "tel:+15551230000", "+15551239999", "", "sip:user@ims.example;user=phone",
		at, smscodec.NewTextContent(" message "), smscodec.ConcatInfo{},
	)
	normalized := buildMTSMSFingerprint(
		"dev-1", "+15551230000", "+15551239999", "", "user@ims.example",
		at.Truncate(time.Second), smscodec.NewTextContent("message"), smscodec.ConcatInfo{},
	)
	if base != normalized {
		t.Fatalf("normalized fingerprint mismatch:\n%s\n%s", base, normalized)
	}
	if nextSecond := buildMTSMSFingerprint(
		"dev-1", "+15551230000", "+15551239999", "", "user@ims.example",
		at.Add(time.Second), smscodec.NewTextContent("message"), smscodec.ConcatInfo{},
	); nextSecond == base {
		t.Fatal("timestamp change did not change fingerprint")
	}
}

func TestReserveMTSMSFingerprintIsConcurrentAndBounded(t *testing.T) {
	svc := &Service{}
	now := time.Unix(1000, 0)
	var accepted atomic.Int64
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if svc.reserveMTSMSFingerprint("same", now) {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 || svc.mtSMSDedupHit.Load() != 63 {
		t.Fatalf("accepted=%d dedup_hits=%d", accepted.Load(), svc.mtSMSDedupHit.Load())
	}

	for i := 0; i < mtSMSFingerprintLimit+100; i++ {
		if !svc.reserveMTSMSFingerprint(fmt.Sprintf("fingerprint-%d", i), now.Add(time.Duration(i))) {
			t.Fatalf("unique fingerprint %d rejected", i)
		}
	}
	svc.mtSMSSeenMu.Lock()
	size := len(svc.mtSMSSeen)
	svc.mtSMSSeenMu.Unlock()
	if size > mtSMSFingerprintLimit {
		t.Fatalf("fingerprint cache size=%d limit=%d", size, mtSMSFingerprintLimit)
	}
}
