package ikev2

import (
	"errors"
)

const (
	PayloadNone   byte = 0
	PayloadSA     byte = 33
	PayloadKE     byte = 34
	PayloadIDi    byte = 35
	PayloadIDr    byte = 36
	PayloadCERT   byte = 37
	PayloadAUTH   byte = 39
	PayloadNonce  byte = 40
	PayloadNotify byte = 41
	PayloadDelete byte = 42
	PayloadVendor byte = 43
	PayloadTSi    byte = 44
	PayloadTSr    byte = 45
	PayloadSK     byte = 46
	PayloadCP     byte = 47
	PayloadEAP    byte = 48
	PayloadSKF    byte = 53

	ExchangeIKE_SA_INIT   byte = 34
	ExchangeIKE_AUTH      byte = 35
	ExchangeCREATE_CHILD  byte = 36
	ExchangeINFORMATIONAL byte = 37

	VersionIKEv2 byte = 0x20

	FlagInitiator byte = 0x08
	FlagVersion   byte = 0x10
	FlagResponse  byte = 0x20

	ProtocolIKE byte = 1
	ProtocolAH  byte = 2
	ProtocolESP byte = 3

	TransformEncryption       uint8 = 1
	TransformPRF              uint8 = 2
	TransformIntegrity        uint8 = 3
	TransformDiffieHellman    uint8 = 4
	TransformExtendedSequence uint8 = 5

	ENCR_AES_CBC    uint16 = 12
	ENCR_AES_CTR    uint16 = 13
	ENCR_AES_GCM_16 uint16 = 20

	PRF_HMAC_SHA1     uint16 = 2
	PRF_HMAC_SHA2_256 uint16 = 5
	PRF_HMAC_SHA2_384 uint16 = 6
	PRF_HMAC_SHA2_512 uint16 = 7

	AUTH_HMAC_SHA1_96      uint16 = 2
	AUTH_AES_XCBC_96       uint16 = 5
	AUTH_HMAC_SHA2_256_128 uint16 = 12
	AUTH_HMAC_SHA2_384_192 uint16 = 13
	AUTH_HMAC_SHA2_512_256 uint16 = 14

	DH_NONE     uint16 = 0
	DH_MODP1024 uint16 = 2
	DH_MODP1536 uint16 = 5
	DH_MODP2048 uint16 = 14
	DH_MODP3072 uint16 = 15
	DH_MODP4096 uint16 = 16
	DH_ECP256   uint16 = 19
	DH_ECP384   uint16 = 20

	ESNNo  uint16 = 0
	ESNYes uint16 = 1

	AttrKeyLength uint16 = 14
	// Attr3GPPAuthLifetime is the private ESP transform attribute used by the
	// vohive binary to derive Child/IKE rekey and reauth timers from the ePDG's
	// negotiated SA lifetime. It is encoded as a TLV with a 4-byte big-endian
	// second count.
	Attr3GPPAuthLifetime uint16 = 16403

	NotifyNATDetectionSourceIP      uint16 = 16388
	NotifyNATDetectionDestinationIP uint16 = 16389
	NotifyCookie                    uint16 = 16390
	NotifyUseTransportMode          uint16 = 16391
	NotifyRekeySA                   uint16 = 16393
	NotifyMOBIKESupported           uint16 = 16396
	// NotifyAuthLifetime carries the number of seconds before the initiator must
	// repeat authentication (RFC 4478). It is sent in a protected IKE_AUTH or
	// INFORMATIONAL exchange with ProtocolID=0 and no SPI.
	NotifyAuthLifetime          uint16 = 16403
	NotifyEAPOnlyAuthentication uint16 = 16417
	// NotifyVendorStatus16410 is a vendor-private status notify the vohive binary
	// appends to every IKE_AUTH request (buildIKEAuthInitPayloads 0x133b360, no
	// data, ProtocolID 0). Meaning undocumented; replicated for parity.
	NotifyVendorStatus16410 uint16 = 16410
	// NotifyInitialContact (RFC 7296 §1.4, type 16384) tells the responder this is
	// the only SA currently active for this initiator SPI. Binary appends it to the
	// IKE_AUTH request.
	NotifyInitialContact  uint16 = 16384
	NotifyChildSANotFound uint16 = 44
	// NotifyInvalidKEPayload (RFC 7296 §3.10.1, type 17) is an IKE_SA_INIT error
	// response whose 2-byte data is the DH group the responder wants; the
	// initiator retries the exchange with a KE payload for that group.
	NotifyInvalidKEPayload uint16 = 17
	// NotifyFragmentationSupported (RFC 7383, type 16430) advertises IKEv2
	// message fragmentation. The binary appends it unconditionally to every
	// IKE_SA_INIT as the last payload (buildIKESAInitPacket 0x134eac0).
	NotifyFragmentationSupported uint16 = 16430

	// MOBIKE (RFC 4555) / Redirect (RFC 5685) private-use notifies used by the
	// ePDG to steer an established SA. Values match the vohive binary's
	// handleIncomingInformational (0x130e8e0): UPDATE_SA_ADDRESSES=16400,
	// ADDITIONAL_IP*=16401, REDIRECT=16407.
	NotifyUpdateSAAddresses uint16 = 16400
	NotifyAdditionalIP      uint16 = 16401
	NotifyRedirect          uint16 = 16407

	IDTypeFQDN       byte = 2
	IDTypeRFC822Addr byte = 3
	IDTypeKeyID      byte = 11

	AuthMethodSharedKeyMIC byte = 2

	CP_CFG_REQUEST byte = 1
	CP_CFG_REPLY   byte = 2

	CPAttrInternalIPv4Address uint16 = 1
	CPAttrInternalIPv4DNS     uint16 = 3
	CPAttrInternalIPv6Address uint16 = 8
	CPAttrInternalIPv6DNS     uint16 = 10

	TSIPv4AddrRange byte = 7
	TSIPv6AddrRange byte = 8
)

var (
	ErrPacketTooShort   = errors.New("ikev2 packet too short")
	ErrPayloadTooShort  = errors.New("ikev2 payload too short")
	ErrPayloadLength    = errors.New("ikev2 payload length exceeds packet")
	ErrInvalidTransform = errors.New("ikev2 invalid transform")
)
