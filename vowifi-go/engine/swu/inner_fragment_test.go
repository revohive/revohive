package swu

import (
	"encoding/binary"
	"testing"
)

func TestFragmentInnerPacketForESPRefragmentsExistingIPv4Fragment(t *testing.T) {
	packet := newSWUTestIPv4Packet(t, 1800)
	binary.BigEndian.PutUint16(packet[6:8], 0x2000|100)
	packet[10], packet[11] = 0, 0
	binary.BigEndian.PutUint16(packet[10:12], ipv4InnerHeaderChecksum(packet[:20]))

	fragments, err := fragmentInnerPacketForESPMTU(packet, 620)
	if err != nil {
		t.Fatalf("fragmentInnerPacketForESPMTU: %v", err)
	}
	if len(fragments) < 2 {
		t.Fatalf("fragments = %d, want at least 2", len(fragments))
	}
	firstFlags := binary.BigEndian.Uint16(fragments[0][6:8])
	if got := firstFlags & 0x1fff; got != 100 {
		t.Fatalf("first offset = %d, want 100", got)
	}
	secondFlags := binary.BigEndian.Uint16(fragments[1][6:8])
	if got := secondFlags & 0x1fff; got <= 100 {
		t.Fatalf("second offset = %d, want > 100", got)
	}
	lastFlags := binary.BigEndian.Uint16(fragments[len(fragments)-1][6:8])
	if lastFlags&0x2000 == 0 {
		t.Fatal("last fragment did not preserve original MF bit")
	}
}
