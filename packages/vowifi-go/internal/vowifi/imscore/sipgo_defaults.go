package imscore

import (
	"time"

	"github.com/emiago/sipgo/sip"
)

const (
	sipgoUDPMTUSize = 65535
	sipgoT1         = time.Second
	sipgoT2         = 4 * time.Second
	sipgoT4         = 5 * time.Second
)

func init() {
	// sipgo keeps these settings in package globals, so configure them before
	// any UA can create a transaction. A one-second T1 avoids retransmitting an
	// IMS bootstrap REGISTER while the usual ePDG round trip is still in flight.
	sip.SetTimers(sipgoT1, sipgoT2, sipgoT4)
	if sip.UDPMTUSize < sipgoUDPMTUSize {
		sip.UDPMTUSize = sipgoUDPMTUSize
	}
}
