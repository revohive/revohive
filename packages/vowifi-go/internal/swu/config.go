package swu

import (
	"context"
	"errors"
	"time"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
	"github.com/iniwex5/vowifi-go/simauth"
)

var ErrNotImplemented = errors.New("vowifi-go swu: not implemented")

// ErrRetransmissionExhausted is the sentinel returned when an IKE request did
// not receive a matching response before its retransmission budget was spent.
// For DPD this means the peer is unreachable and the session must be torn down.
// Matches the closed-completion sentinel in the binary's sendEncryptedWithRetry
// (0x1335e20).
var ErrRetransmissionExhausted = errors.New("vowifi-go swu: IKE retransmission exhausted")

const (
	// IKEv2 does not negotiate generic SA lifetimes. Keep a conservative local
	// policy so sessions whose ePDG omits AUTH_LIFETIME still rekey before the
	// common eight-hour hard lifetime. Negotiated or explicitly configured
	// intervals take precedence.
	defaultSALifetimeSeconds = 8 * 60 * 60
	rekeyFailureRetryDelay   = 30 * time.Second
	maxRekeyFailures         = 3
)

type NegotiationError struct {
	Reason string
	// Retryable marks a recoverable IKE_SA_INIT rejection (cookie challenge or
	// INVALID_KE_PAYLOAD group switch) that runIKESAInitExchange should retry
	// rather than surface. Terminal negotiation failures leave it false.
	Retryable bool
}

func (e *NegotiationError) Error() string {
	if e == nil || e.Reason == "" {
		return "swu negotiation failed"
	}
	return "swu negotiation failed: " + e.Reason
}

// DefaultIKEProposals is the carrier-neutral IKE SA compatibility set. It offers
// both modern and legacy transform combinations in a stable preference order;
// an evidence-backed carrier preset may narrow the set when required.
var DefaultIKEProposals = []string{
	"aes128-sha256-modp2048", // AES-128 / SHA2_256 / PRF_SHA2_256 / DH 14
	"aes128-sha256-modp1024", // AES-128 / SHA2_256 / PRF_SHA2_256 / DH 2
	"aes128-sha1-modp1024",   // AES-128 / SHA1     / PRF_SHA1     / DH 2
	"aes256-sha1-modp1024",   // AES-256 / SHA1     / PRF_SHA1     / DH 2
}

// DefaultESPProposals is the carrier-neutral Child SA compatibility set. It
// prefers GCM and retains CBC fallbacks for broadly deployed ePDGs.
var DefaultESPProposals = []string{
	"aes256gcm16",
	"aes128gcm16",
	"aes128-sha256",
	"aes128-sha1",
}

type Config struct {
	SessionID  string
	DeviceID   string
	RemoteAddr string
	LocalAddr  string
	Transport  swutransport.TransportConfig
	Identity   string
	IMSI       string
	MCC        string
	MNC        string
	// APN is the IDr sent in IKE_AUTH (FQDN, e.g. "ims"): the ePDG uses it to
	// select the PDN. Mirrors the binary's buildIKEAuthInitPayloads (0x133b360),
	// which types the configured APN as IDType FQDN (2).
	APN                         string
	DHGroup                     uint16
	SPIr                        uint64
	ChildSPIi                   uint32
	IKEProposals                []string
	ESPProposals                []string
	IPStack                     string
	AlgorithmPolicy             string
	AKAChallengeMode            string
	AllowEncryption             bool
	FastReauthID                string
	FastReauthMK                []byte
	FastReauthKEncr             []byte
	FastReauthKAut              []byte
	AKAProvider                 simauth.AKAProvider
	ReplayWindow                int
	DPDIntervalSeconds          int
	NATKeepaliveSeconds         int
	ChildSARekeyIntervalSeconds int
	IKESARekeyIntervalSeconds   int
	ReauthIntervalSeconds       int
	OnSessionDown               func()
	OnInnerNetworkChange        func(context.Context, InnerNetworkChange) error
	// RetryConfig overrides the IKE TaskManager retransmission parameters. A zero
	// value falls back to the product defaults (DefaultRetryConfig); tests use a
	// short timeout to exercise the retransmission path quickly.
	RetryConfig RetryConfig
	// RetransmitTick overrides the TaskManager's retransmission ticker interval
	// (default 500 ms). A shorter tick lets tests drive retransmission quickly.
	RetransmitTick time.Duration
}

// DefaultConfig returns the single carrier-neutral SWu profile. Runtime identity,
// transport and SIM dependencies are filled by runtimehost; a carrier preset may
// override only values backed by A/B evidence.
func DefaultConfig() Config {
	return Config{
		APN:              "ims",
		IKEProposals:     append([]string(nil), DefaultIKEProposals...),
		ESPProposals:     append([]string(nil), DefaultESPProposals...),
		IPStack:          "dual",
		AKAChallengeMode: "minimal",
		AllowEncryption:  true,
	}
}

type InnerNetworkChange struct {
	Previous ikev2.CPConfig
	Current  ikev2.CPConfig
}

type IKETransport interface {
	SendIKE([]byte) error
	ReceiveIKE(context.Context) (swutransport.Packet, error)
}

type algorithmPlan struct {
	Policy     string
	Allowed    map[string]bool
	Encryption bool
}
