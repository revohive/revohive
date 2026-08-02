package ikev2

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net"
)

func CalculateNATDetectionHash(spii, spir uint64, ip []byte, port uint16) []byte {
	h := sha1.New()
	var b [18]byte
	binary.BigEndian.PutUint64(b[0:8], spii)
	binary.BigEndian.PutUint64(b[8:16], spir)
	h.Write(b[:16])
	h.Write(ip)
	binary.BigEndian.PutUint16(b[:2], port)
	h.Write(b[:2])
	return h.Sum(nil)
}

func CreateNATDetectionNotify(spii, spir uint64, ip []byte, port uint16, source bool) *EncryptedPayloadNotify {
	notifyType := NotifyNATDetectionDestinationIP
	if source {
		notifyType = NotifyNATDetectionSourceIP
	}
	return &EncryptedPayloadNotify{
		ProtocolID: ProtocolIKE,
		NotifyType: notifyType,
		Data:       CalculateNATDetectionHash(spii, spir, ip, port),
	}
}

func NotifyTypeToString(t uint16) string {
	switch t {
	case NotifyNATDetectionSourceIP:
		return "NAT_DETECTION_SOURCE_IP"
	case NotifyNATDetectionDestinationIP:
		return "NAT_DETECTION_DESTINATION_IP"
	case NotifyCookie:
		return "COOKIE"
	case NotifyUseTransportMode:
		return "USE_TRANSPORT_MODE"
	case NotifyRekeySA:
		return "REKEY_SA"
	case NotifyAuthLifetime:
		return "AUTH_LIFETIME"
	case NotifyEAPOnlyAuthentication:
		return "EAP_ONLY_AUTHENTICATION"
	case NotifyChildSANotFound:
		return "CHILD_SA_NOT_FOUND"
	default:
		return fmt.Sprintf("NOTIFY_%d", t)
	}
}

func clone(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}

func cloneIP4(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return net.IP(clone(v4))
	}
	return net.IPv4zero
}

func cloneIP16(ip net.IP) net.IP {
	if v16 := ip.To16(); v16 != nil {
		return net.IP(clone(v16))
	}
	return net.IPv6zero
}
