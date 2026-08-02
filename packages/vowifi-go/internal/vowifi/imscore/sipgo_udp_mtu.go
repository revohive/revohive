package imscore

import "github.com/emiago/sipgo/sip"

const sipgoUDPMTUSize = 65535

func init() {
	if sip.UDPMTUSize < sipgoUDPMTUSize {
		sip.UDPMTUSize = sipgoUDPMTUSize
	}
}
