package imscore

import (
	"testing"

	"github.com/emiago/sipgo/sip"
)

func TestSIPGoDefaults(t *testing.T) {
	if sip.T1 != sipgoT1 {
		t.Fatalf("sipgo T1 = %s, want %s", sip.T1, sipgoT1)
	}
	if sip.T2 != sipgoT2 {
		t.Fatalf("sipgo T2 = %s, want %s", sip.T2, sipgoT2)
	}
	if sip.T4 != sipgoT4 {
		t.Fatalf("sipgo T4 = %s, want %s", sip.T4, sipgoT4)
	}
	if sip.Timer_A != sipgoT1 || sip.Timer_E != sipgoT1 {
		t.Fatalf("sipgo initial retransmission timers = A:%s E:%s, want %s", sip.Timer_A, sip.Timer_E, sipgoT1)
	}
	if sip.UDPMTUSize < sipgoUDPMTUSize {
		t.Fatalf("sipgo UDP MTU = %d, want at least %d", sip.UDPMTUSize, sipgoUDPMTUSize)
	}
}
