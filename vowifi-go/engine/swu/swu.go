package swu

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	mathrand "math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	enginecrypto "github.com/iniwex5/vowifi-go/engine/crypto"
	"github.com/iniwex5/vowifi-go/engine/driver"
	"github.com/iniwex5/vowifi-go/engine/eap"
	"github.com/iniwex5/vowifi-go/engine/ikev2"
	"github.com/iniwex5/vowifi-go/engine/ipsec"
	"github.com/iniwex5/vowifi-go/engine/sim"
	"go.uber.org/zap"
)

const (
	DataplaneModeUserspace = "userspace"
	DataplaneModeXFRM      = "xfrm"
)

var ErrNotImplemented = errors.New("vowifi-go swu: not implemented")

// ErrRetransmissionExhausted is the sentinel returned when an IKE request did
// not receive a matching response before its retransmission budget was spent.
// For DPD this means the peer is unreachable and the session must be torn down.
// Matches the closed-completion sentinel in the binary's sendEncryptedWithRetry
// (0x1335e20).
var ErrRetransmissionExhausted = errors.New("vowifi-go swu: IKE retransmission exhausted")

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

type Session struct {
	mu        sync.RWMutex
	cfg       *Config
	logger    *zap.Logger
	spii      uint64
	spir      uint64
	childSPIi uint32
	ni        []byte
	nr        []byte
	dh        *enginecrypto.DiffieHellman
	// forcedDHGroup overrides the configured DH group for an IKE_SA_INIT retry
	// after the responder answers INVALID_KE_PAYLOAD with its preferred group.
	forcedDHGroup    uint16
	prf              enginecrypto.PRF
	encKeyLen        int
	integKeyLen      int
	keys             *ikev2.IKESAKeys
	oldIP            string
	newIP            string
	natDetected      bool
	closed           bool
	sendCookie       bool
	cookie           []byte
	fastReauthCtx    *eap.FastReauthContext
	childSPIr        uint32
	childSAIn        *ipsec.SecurityAssociation
	childSAOut       *ipsec.SecurityAssociation
	cpConfig         ikev2.CPConfig
	tsi              []ikev2.TrafficSelector
	tsr              []ikev2.TrafficSelector
	ikeFragmentMTU   int
	fragments        *fragmentBuffer
	socket           *ipsec.SocketManager
	innerPacketMu    sync.RWMutex
	innerPacket      InnerPacketEndpoint
	dataPlaneCancel  context.CancelFunc
	netUndos         []func() error
	xfrmMgr          *driver.XFRMManager
	xfrmIfID         int
	xfrmLocalIP      net.IP
	xfrmRemoteIP     net.IP
	xfrmLocalPort    int
	xfrmRemotePort   int
	xfrmPolicies     []driver.XFRMSPConfig
	xfrmExpireCancel context.CancelFunc
	xfrmSoftExpires  uint64
	xfrmHardExpires  uint64
	msgBuffer        []byte
	respMsgBuffer    []byte
	responderIDr     *ikev2.EncryptedPayloadID
	akaProvider      sim.AKAProvider
	eapKeys          eap.Keys
	eapKeySet        bool
	eapIdentity      string
	// akaIdentityTranscript is the ordered EAP-AKA/Identity request+response
	// transcript used to answer an optional AT_CHECKCODE challenge.  The closed
	// implementation keeps this transcript separately from general EAP tracing.
	akaIdentityTranscript [][]byte
	established           bool
	nextMessageID         uint32
	natCancel             context.CancelFunc
	dpdCancel             context.CancelFunc
	childRekeyCancel      context.CancelFunc
	ikeRekeyCancel        context.CancelFunc
	reauthCancel          context.CancelFunc
	reauthTrigger         chan struct{}
	rekeyMu               sync.Mutex
	reauthMu              sync.Mutex
	lastRekeyTime         time.Time
	lastIKERekeyTime      time.Time
	authLifetime          int
	// IKE control plane (binary connectOnce 0x1322660 / ikeDispatchLoop
	// 0x130d400). The dispatcher is the single resident reader of the IKE
	// transport; all outgoing encrypted IKE goes through taskMgr, which gives
	// windowed retransmission (G1), keeps ikePackets drained (G2), and
	// serializes requests by message ID (G3).
	sessionCtx      context.Context
	sessionCancel   context.CancelFunc
	transport       IKETransport
	taskMgr         *TaskManager
	ikeMu           sync.Mutex
	ikeStarted      bool
	ikeControlAlive bool
	lastInboundTime time.Time
	ikeFrags        *ikeFragmentCollector
	// onSessionDown, when set, is invoked instead of cancelling sessionCtx when
	// the peer tears the SA down (Delete-IKE / Redirect) or is unreachable (DPD
	// exhaustion). It is the hook a future runtimehost reconnect loop would use;
	// unset in production today, so triggerSessionDown falls back to cancel.
	onSessionDown func()
}

// DefaultIKEProposals is the IKE SA proposal set used when Config.IKEProposals is
// empty (no carrier preset matched). It mirrors the binary's hardcoded default
// (engine_swu.buildIKEProposals empty-branch → engine_ikev2.CreateMultiProposalIKE,
// rodata 0x2547293 + 0x254208d) and offers DH group 2 (modp1024) so a Telekom-class
// ePDG that mandates group 2 finds a match instead of silently dropping the INIT.
var DefaultIKEProposals = []string{
	"aes128-sha256-modp2048", // AES-128 / SHA2_256 / PRF_SHA2_256 / DH 14
	"aes128-sha256-modp1024", // AES-128 / SHA2_256 / PRF_SHA2_256 / DH 2
	"aes128-sha1-modp1024",   // AES-128 / SHA1     / PRF_SHA1     / DH 2
	"aes256-sha1-modp1024",   // AES-256 / SHA1     / PRF_SHA1     / DH 2
}

// DefaultESPProposals is the Child SA proposal set used when Config.ESPProposals
// is empty. It mirrors the binary's CreateMultiProposalESP default branch
// (0x12ee760): GCM first, then CBC fallbacks used by Telekom-class ePDGs.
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
	AKAProvider                 sim.AKAProvider
	NetTools                    any
	XFRMOps                     driver.XFRMOps
	DataplaneMode               string
	TUNName                     string
	TUNMTU                      int
	TUNFactory                  TUNFactory
	XFRMInterfaceName           string
	XFRMParentInterface         string
	XFRMIfID                    int
	XFRMMark                    uint32
	ReplayWindow                int
	DPDIntervalSeconds          int
	NATKeepaliveSeconds         int
	ChildSARekeyIntervalSeconds int
	IKESARekeyIntervalSeconds   int
	ReauthIntervalSeconds       int
	// RetryConfig overrides the IKE TaskManager retransmission parameters. A zero
	// value falls back to the binary defaults (DefaultRetryConfig); tests use a
	// short timeout to exercise the retransmission path quickly.
	RetryConfig RetryConfig
	// RetransmitTick overrides the TaskManager's retransmission ticker interval
	// (default 500 ms). A shorter tick lets tests drive retransmission quickly.
	RetransmitTick time.Duration
}

type IKETransport interface {
	SendIKE([]byte) error
	ReceiveIKE(context.Context) (ipsec.Packet, error)
}

type TUN interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
	DeviceName() string
}

type TUNFactory func(name string) (TUN, error)

type InnerPacketEndpoint interface {
	WritePacket(context.Context, []byte) error
	ReadPacket(context.Context) ([]byte, error)
	Close() error
	Snapshot() InnerPacketSnapshot
}

type InnerPacketSnapshot struct {
	InboundPackets      uint64
	OutboundPackets     uint64
	EncapsulationErrors uint64
	SAMisses            uint64
	SendErrors          uint64
	DecapsulationErrors uint64
	LastInboundLen      uint64
	LastOutboundLen     uint64
}

type dataPlaneRuntimeStats struct {
	inboundPackets      uint64
	outboundPackets     uint64
	encapsulationErrors uint64
	saMisses            uint64
	sendErrors          uint64
	decapsulationErrors uint64
	lastInboundLen      uint64
	lastOutboundLen     uint64
}

type userspaceInnerPacketEndpoint struct {
	session *Session
	inbound chan []byte
	done    chan struct{}
	closeMu sync.RWMutex
	closed  bool
	stats   dataPlaneRuntimeStats
}

type tunInnerPacketEndpoint struct {
	session *Session
	tun     TUN
	inbound chan []byte
	done    chan struct{}
	cancel  context.CancelFunc
	closeMu sync.RWMutex
	closed  bool
	stats   dataPlaneRuntimeStats
}

type algorithmPlan struct {
	Policy     string
	Allowed    map[string]bool
	Encryption bool
}

func NewSession(cfg *Config, logger *zap.Logger) *Session {
	if cfg == nil {
		cfg = &Config{}
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	session := &Session{
		cfg:            cfg,
		logger:         logger,
		spii:           randomUint64(),
		spir:           cfg.SPIr,
		childSPIi:      cfg.ChildSPIi,
		ikeFragmentMTU: 1280,
		fragments:      newFragmentBuffer(),
		fastReauthCtx:  eap.NewFastReauthContext(),
		akaProvider:    cfg.AKAProvider,
		reauthTrigger:  make(chan struct{}, 1),
		ikeFrags:       newIKEFragmentCollector(),
	}
	session.configureDefaultAlgorithms()
	if cfg.FastReauthID != "" && len(cfg.FastReauthMK) > 0 {
		session.fastReauthCtx.SaveReauthData(cfg.FastReauthID, cfg.FastReauthMK, cfg.FastReauthKEncr, cfg.FastReauthKAut)
	}
	return session
}

func (s *Session) GenerateIKESAKeys(nr []byte) error {
	if s == nil {
		return ErrNotImplemented
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dh == nil || len(s.dh.SharedKey) == 0 {
		return errors.New("ike shared key unavailable")
	}
	if s.prf == nil {
		return errors.New("ike prf unavailable")
	}
	if len(s.ni) == 0 {
		return errors.New("ike initiator nonce unavailable")
	}
	if len(nr) == 0 {
		return errors.New("ike responder nonce unavailable")
	}
	s.nr = clone(nr)

	prfKeyLen := s.prf.KeyLen()
	nonceSeed := nonceSeedForSKEYSEED(s.ni, s.nr, prfKeyLen)
	skeyseed := s.prf.Compute(nonceSeed, s.dh.SharedKey)
	defer enginecrypto.Wipe(skeyseed)

	seed := make([]byte, 0, len(s.ni)+len(s.nr)+16)
	seed = append(seed, s.ni...)
	seed = append(seed, s.nr...)
	var spiBytes [16]byte
	binary.BigEndian.PutUint64(spiBytes[0:8], s.spii)
	binary.BigEndian.PutUint64(spiBytes[8:16], s.spir)
	seed = append(seed, spiBytes[:]...)

	totalLen := 3*prfKeyLen + 2*s.integKeyLen + 2*s.encKeyLen
	keymat, err := enginecrypto.PrfPlus(s.prf, skeyseed, seed, totalLen)
	if err != nil {
		return err
	}
	defer enginecrypto.Wipe(keymat)

	keys, err := splitIKESAKeys(keymat, prfKeyLen, s.integKeyLen, s.encKeyLen)
	if err != nil {
		return err
	}
	s.keys = keys
	return nil
}

func (s *Session) Keys() *ikev2.IKESAKeys {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.keys == nil {
		return nil
	}
	return cloneIKESAKeys(s.keys)
}

func (s *Session) SetResponderSPI(spi uint64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.spir = spi
	s.mu.Unlock()
}

func (s *Session) SetNonces(ni, nr []byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.ni = clone(ni)
	s.nr = clone(nr)
	s.mu.Unlock()
}

func (s *Session) setDHForTest(dh *enginecrypto.DiffieHellman) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.dh = dh
	s.mu.Unlock()
}

// Connect runs one IKE_SA_INIT + IKE_AUTH handshake over the provided transport
// using the resident dispatcher and TaskManager (so the exchange is retransmitted
// and responses are routed by message ID). It does not bring up the established
// data plane — that is ConnectUDP/connectOnce's job. Connect is the injected-
// transport entry used by tests; ConnectUDP is the production UDP entry.
func (s *Session) Connect(ctx context.Context, transport IKETransport) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if transport == nil {
		return errors.New("IKE transport unavailable")
	}
	if err := s.startSessionRuntime(transport); err != nil {
		return err
	}
	if err := s.handshake(ctx); err != nil {
		s.stopSessionRuntime()
		return err
	}
	return nil
}

// handshake performs the IKE_SA_INIT and IKE_AUTH exchanges. Every request goes
// through sendEncryptedWithRetry/awaitReply, so retransmission (G1) and response
// routing by the dispatcher (G2/G3) apply to the handshake too.
func (s *Session) handshake(ctx context.Context) error {
	initStartedAt := time.Now()
	if err := s.runIKESAInitExchange(ctx); err != nil {
		if s.logger != nil {
			s.logger.Warn("IKE SA_INIT 阶段失败",
				s.swuLogFields(
					zap.Int64("elapsed_ms", time.Since(initStartedAt).Milliseconds()),
					zap.Error(err),
				)...,
			)
		}
		return err
	}
	if s.logger != nil {
		s.logger.Info("IKE SA_INIT 阶段完成",
			s.swuLogFields(zap.Int64("elapsed_ms", time.Since(initStartedAt).Milliseconds()))...,
		)
	}
	authStartedAt := time.Now()
	if err := s.runIKEAuthLoop(ctx); err != nil {
		if s.logger != nil {
			s.logger.Warn("IKE_AUTH/EAP 阶段失败",
				s.swuLogFields(
					zap.Int64("elapsed_ms", time.Since(authStartedAt).Milliseconds()),
					zap.Error(err),
				)...,
			)
		}
		return err
	}
	if s.logger != nil {
		s.logger.Info("IKE_AUTH/EAP 阶段完成",
			s.swuLogFields(zap.Int64("elapsed_ms", time.Since(authStartedAt).Milliseconds()))...,
		)
	}
	return nil
}

// connectOnce is the single lifecycle entry shared by the initial ConnectUDP and
// the reauth path (binary connectOnce 0x1322660): it runs the full handshake and
// then brings up the established data plane and timers. It does not block — the
// reauth timer loop drives re-authentication in the background, preserving
// ConnectUDP's synchronous "return once the tunnel is up" contract.
func (s *Session) connectOnce(ctx context.Context) error {
	startedAt := time.Now()
	if err := s.handshake(ctx); err != nil {
		return err
	}
	s.logSessionEstablished(time.Since(startedAt))
	return s.bringUpEstablished(ctx)
}

// runIKEAuthLoop sends the IKE_AUTH init and walks the EAP challenge rounds until
// the responder's final AUTH response arrives (and is verified + Child SA
// installed). Mirrors the binary's runIKEAuthLoop (0x131f7c0): each round-trip
// is a sendEncryptedWithRetry request whose response the dispatcher routes back.
func (s *Session) runIKEAuthLoop(ctx context.Context) error {
	initPayloads, err := s.buildIKEAuthInitPayloads()
	if err != nil {
		return err
	}
	reply, err := s.sendEncryptedWithRetry(ctx, ikev2.ExchangeIKE_AUTH, initPayloads)
	if err != nil {
		return err
	}
	for round := 0; round < maxIKEAuthRounds; round++ {
		packet, raw, err := s.decryptReply(reply)
		if err != nil {
			return err
		}
		if packet == nil {
			return errors.New("IKE_AUTH response incomplete")
		}
		if packet.Header == nil || packet.Header.ExchangeType != ikev2.ExchangeIKE_AUTH {
			return errors.New("unexpected IKE_AUTH exchange packet")
		}
		if hasPayloadType(packet, ikev2.PayloadAUTH) {
			return s.handleParsedIKEAuthFinalResp(packet, raw)
		}
		payloads, err := s.buildIKEAuthEAPPayloads(packet)
		if err != nil {
			return err
		}
		reply, err = s.sendEncryptedWithRetry(ctx, ikev2.ExchangeIKE_AUTH, payloads)
		if err != nil {
			return err
		}
	}
	return errors.New("IKE_AUTH EAP round limit exceeded")
}

const maxIKEAuthRounds = 8

// maxIKESAInitAttempts bounds IKE_SA_INIT rebuilds across recoverable
// rejections (a cookie challenge plus one or more INVALID_KE_PAYLOAD group
// switches) before giving up.
const maxIKESAInitAttempts = 4

func (s *Session) ConnectUDP(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	localAddr := strings.TrimSpace(s.cfg.LocalAddr)
	if localAddr == "" {
		localAddr = "0.0.0.0:0"
	}
	remoteAddr := strings.TrimSpace(s.cfg.RemoteAddr)
	if remoteAddr == "" {
		return errors.New("SWu remote address unavailable")
	}
	socket, err := ipsec.NewSocketManager(localAddr, remoteAddr)
	if err != nil {
		return err
	}
	if err := socket.Start(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	if s.socket != nil {
		_ = s.socket.Stop()
	}
	s.socket = socket
	s.mu.Unlock()
	if err := s.startSessionRuntime(socket); err != nil {
		s.abortConnect(socket)
		return err
	}
	if err := s.connectOnce(ctx); err != nil {
		s.abortConnect(socket)
		return err
	}
	return nil
}

// abortConnect unwinds a failed ConnectUDP: stop the IKE runtime (dispatcher +
// TaskManager), tear down any partial data plane, drop the socket ownership and
// close it. Matches the binary's connectOnce error paths.
func (s *Session) abortConnect(socket *ipsec.SocketManager) {
	s.stopSessionRuntime()
	s.stopDataPlane()
	s.mu.Lock()
	if s.socket == socket {
		s.socket = nil
	}
	s.mu.Unlock()
	if socket != nil {
		_ = socket.Stop()
	}
}

// bringUpEstablished starts the post-handshake userspace/XFRM data plane and
// the five established-phase timers (NAT keepalive, DPD, Child-SA rekey, IKE-SA
// rekey, reauth). It is shared by the initial ConnectUDP bring-up and the reauth
// path so both converge on identical lifecycle wiring (binary connectOnce
// 0x1322660 success-tail). It returns the first error without unwinding; callers
// stop the data plane / socket as appropriate to their context.
func (s *Session) bringUpEstablished(ctx context.Context) error {
	if err := s.startEstablishedDataPlane(ctx); err != nil {
		return err
	}
	// The IKE SA is now established: arm the dispatcher's unsolicited handler so
	// server-initiated DPD/Delete/rekey get answered (binary startIKEControlLoop
	// 0x130d360 sets ikeControlAlive in the connectOnce success tail).
	s.ikeMu.Lock()
	s.ikeControlAlive = true
	s.ikeMu.Unlock()
	if err := s.StartNATKeepalive(ctx); err != nil {
		return err
	}
	if err := s.StartDPD(ctx); err != nil {
		return err
	}
	if err := s.StartChildSARekey(ctx); err != nil {
		return err
	}
	if err := s.StartIKESARekey(ctx); err != nil {
		return err
	}
	if err := s.StartIKEReauth(ctx); err != nil {
		return err
	}
	s.logSARekeyTimerParams()
	return nil
}

// stopEstablishedTimers cancels the NAT-keepalive, DPD, and rekey timer
// goroutines without touching the data plane, socket, or the reauth loop's own
// context. The reauth path runs *inside* runIKEReauthLoop, so cancelling
// reauthCancel here would cancel the very ctx passed to the re-handshake's
// Connect call; the rekey timers are already serialized by rekeyMu, but DPD
// (which does not take rekeyMu) must be quiesced before keys are wiped. Close
// cancels all five timers inline itself.
func (s *Session) stopEstablishedTimers() {
	// Disarm the unsolicited handler so a key-wiping reauth reset does not race
	// with the dispatcher trying to decrypt on the old SA.
	s.ikeMu.Lock()
	s.ikeControlAlive = false
	s.ikeMu.Unlock()
	s.mu.Lock()
	cancels := []context.CancelFunc{s.natCancel, s.dpdCancel, s.childRekeyCancel, s.ikeRekeyCancel}
	s.natCancel = nil
	s.dpdCancel = nil
	s.childRekeyCancel = nil
	s.ikeRekeyCancel = nil
	s.mu.Unlock()
	for _, c := range cancels {
		if c != nil {
			c()
		}
	}
}

func (s *Session) Socket() *ipsec.SocketManager {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.socket
}

func (s *Session) Established() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.established
}

func (s *Session) CPConfig() ikev2.CPConfig {
	if s == nil {
		return ikev2.CPConfig{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneCPConfig(s.cpConfig)
}

func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	socket := s.socket
	s.socket = nil
	natCancel := s.natCancel
	s.natCancel = nil
	dpdCancel := s.dpdCancel
	s.dpdCancel = nil
	childRekeyCancel := s.childRekeyCancel
	s.childRekeyCancel = nil
	ikeRekeyCancel := s.ikeRekeyCancel
	s.ikeRekeyCancel = nil
	reauthCancel := s.reauthCancel
	s.reauthCancel = nil
	s.mu.Unlock()
	if natCancel != nil {
		natCancel()
	}
	if dpdCancel != nil {
		dpdCancel()
	}
	if childRekeyCancel != nil {
		childRekeyCancel()
	}
	if ikeRekeyCancel != nil {
		ikeRekeyCancel()
	}
	if reauthCancel != nil {
		reauthCancel()
	}
	s.ikeMu.Lock()
	s.ikeControlAlive = false
	s.ikeMu.Unlock()
	s.stopDataPlane()
	s.stopSessionRuntime()
	if socket != nil {
		return socket.Stop()
	}
	return nil
}

func (s *Session) runIKESAInitExchange(ctx context.Context) error {
	for attempts := 0; attempts < maxIKESAInitAttempts; attempts++ {
		initPacket, err := s.buildIKESAInitPacket()
		if err != nil {
			return err
		}
		// IKE_SA_INIT is message ID 0; the dispatcher routes the (plaintext)
		// response back through the TaskManager like any encrypted request.
		reply, err := s.awaitReply(ctx, 0, [][]byte{initPacket})
		if err != nil {
			return err
		}
		if err := s.handleIKESAInitResp(reply[0]); err != nil {
			// Cookie challenge and INVALID_KE_PAYLOAD are recoverable: the handler
			// stashed the cookie / responder DH group, so rebuild and retry.
			if negotiationErr, ok := err.(*NegotiationError); ok && negotiationErr.Retryable {
				continue
			}
			return err
		}
		return nil
	}
	return &NegotiationError{Reason: "IKE_SA_INIT retry limit exceeded"}
}

func (s *Session) handleIKESAInitResp(resp []byte) error {
	if s == nil {
		return ErrNotImplemented
	}
	s.mu.Lock()
	s.respMsgBuffer = clone(resp)
	s.mu.Unlock()

	packet, err := ikev2.DecodePacket(resp)
	if err != nil {
		return err
	}
	if packet.Header == nil || packet.Header.ExchangeType != ikev2.ExchangeIKE_SA_INIT {
		return &NegotiationError{Reason: "unexpected IKE_SA_INIT response exchange"}
	}
	if packet.Header.SPIi != s.spii {
		return &NegotiationError{Reason: "IKE_SA_INIT response SPIi mismatch"}
	}

	var sa *ikev2.EncryptedPayloadSA
	var ke *ikev2.EncryptedPayloadKE
	var nonce *ikev2.EncryptedPayloadNonce
	var natSource, natDestination []byte
	for _, payload := range packet.Payloads {
		switch p := payload.(type) {
		case *ikev2.EncryptedPayloadSA:
			sa = p
		case *ikev2.EncryptedPayloadKE:
			ke = p
		case *ikev2.EncryptedPayloadNonce:
			nonce = p
		case *ikev2.EncryptedPayloadNotify:
			switch p.NotifyType {
			case ikev2.NotifyCookie:
				s.mu.Lock()
				s.cookie = clone(p.Data)
				s.sendCookie = len(p.Data) > 0
				s.mu.Unlock()
				return &NegotiationError{Reason: "IKE_SA_INIT cookie requested", Retryable: true}
			case ikev2.NotifyInvalidKEPayload:
				if len(p.Data) < 2 {
					return &NegotiationError{Reason: "IKE_SA_INIT INVALID_KE_PAYLOAD missing group"}
				}
				group := binary.BigEndian.Uint16(p.Data[:2])
				s.logInvalidKEPayloadRetry(group)
				s.mu.Lock()
				s.forcedDHGroup = group
				s.dh = nil // regenerate the KE for the responder's group on retry
				s.mu.Unlock()
				return &NegotiationError{
					Reason:    fmt.Sprintf("IKE_SA_INIT INVALID_KE_PAYLOAD; retrying with group %d", group),
					Retryable: true,
				}
			case ikev2.NotifyNATDetectionSourceIP:
				natSource = clone(p.Data)
			case ikev2.NotifyNATDetectionDestinationIP:
				natDestination = clone(p.Data)
			}
		}
	}
	if sa == nil {
		return &NegotiationError{Reason: "IKE_SA_INIT response missing SA"}
	}
	if ke == nil {
		return &NegotiationError{Reason: "IKE_SA_INIT response missing KE"}
	}
	if nonce == nil || len(nonce.Data) == 0 {
		return &NegotiationError{Reason: "IKE_SA_INIT response missing nonce"}
	}
	if err := s.applySelectedIKEProposal(sa); err != nil {
		return err
	}
	s.mu.Lock()
	if s.dh == nil {
		s.mu.Unlock()
		return errors.New("ike diffie-hellman state unavailable")
	}
	if s.dh.Group != 0 && ke.Group != 0 && s.dh.Group != ke.Group {
		s.mu.Unlock()
		return &NegotiationError{Reason: fmt.Sprintf("invalid KE group %d", ke.Group)}
	}
	s.spir = packet.Header.SPIr
	s.nr = clone(nonce.Data)
	dh := s.dh
	s.mu.Unlock()
	if _, err := dh.ComputeSharedSecret(ke.Data); err != nil {
		return fmt.Errorf("compute IKE DH: %w", err)
	}
	s.applyNATDetection(packet.Header.SPIr, natSource, natDestination)
	return s.GenerateIKESAKeys(nonce.Data)
}

func (s *Session) applyNATDetection(spir uint64, peerSourceHash, peerDestinationHash []byte) {
	if s == nil || (len(peerSourceHash) == 0 && len(peerDestinationHash) == 0) {
		return
	}
	localIP, localPort, remoteIP, remotePort := s.natDetectionAddrs()
	natDetected := false
	if len(peerSourceHash) > 0 {
		if remoteIP == nil || !hmac.Equal(peerSourceHash, ikev2.CalculateNATDetectionHash(s.spii, spir, remoteIP, remotePort)) {
			natDetected = true
		}
	}
	if len(peerDestinationHash) > 0 {
		if localIP == nil || !hmac.Equal(peerDestinationHash, ikev2.CalculateNATDetectionHash(s.spii, spir, localIP, localPort)) {
			natDetected = true
		}
	}
	if !natDetected {
		return
	}
	s.mu.Lock()
	s.natDetected = true
	socket := s.socket
	s.mu.Unlock()
	if socket != nil {
		socket.SetRemotePort(4500)
		_ = socket.SetUDPEncap()
	}
	if s.logger != nil {
		s.logger.Debug("IKE NAT detected; switching IKE transport to UDP/4500")
	}
}

func (s *Session) buildIKESAInitPacket() ([]byte, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	// NAT-D hashes cover the resolved ePDG address and the bound/probed local
	// address (binary buildIKESAInitPacket 0x134eac0). Computed before s.mu
	// because the source-IP route probe may block briefly on first build.
	localIP, localPort, remoteIP, remotePort := s.natDetectionAddrs()

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ni) == 0 {
		ni, err := enginecrypto.RandomBytes(32)
		if err != nil {
			return nil, fmt.Errorf("generate IKE initiator nonce: %w", err)
		}
		s.ni = ni
	}
	group := s.cfg.DHGroup
	if s.forcedDHGroup != 0 {
		group = s.forcedDHGroup // responder-requested group after INVALID_KE_PAYLOAD
	}
	if group == 0 {
		group = ikev2.DH_MODP2048
	}
	if s.dh == nil || s.dh.Group != group {
		dh, err := enginecrypto.NewDiffieHellman(group)
		if err != nil {
			return nil, err
		}
		if err := dh.GenerateKey(); err != nil {
			return nil, err
		}
		s.dh = dh
	}
	proposals := s.cfg.IKEProposals
	if len(proposals) == 0 {
		proposals = DefaultIKEProposals
	}
	saPayload, err := ikev2.CreateMultiProposalIKE(proposals...)
	if err != nil {
		return nil, err
	}
	s.logIKESAInitProposalProfile(0, proposals, saPayload)
	// Payload order mirrors the binary: [Cookie?] SA KE Nonce NAT-D-src NAT-D-dest
	// Fragmentation. The two NAT-D notifies are always present in production
	// (the socket supplies resolved addresses); dest is no longer gated on the
	// FQDN parsing to an IP. Fragmentation (16430) is unconditional, ProtocolID=0.
	payloads := make([]ikev2.Payload, 0, 7)
	if s.sendCookie && len(s.cookie) > 0 {
		payloads = append(payloads, &ikev2.EncryptedPayloadNotify{ProtocolID: ikev2.ProtocolIKE, NotifyType: ikev2.NotifyCookie, Data: clone(s.cookie)})
	}
	payloads = append(payloads,
		saPayload,
		&ikev2.EncryptedPayloadKE{Group: group, Data: s.dh.PublicKeyBytes()},
		&ikev2.EncryptedPayloadNonce{Data: clone(s.ni)},
	)
	if localIP != nil {
		payloads = append(payloads, ikev2.CreateNATDetectionNotify(s.spii, 0, localIP, localPort, true))
	}
	if remoteIP != nil {
		payloads = append(payloads, ikev2.CreateNATDetectionNotify(s.spii, 0, remoteIP, remotePort, false))
	}
	payloads = append(payloads, &ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyFragmentationSupported})
	packet := &ikev2.IKEPacket{
		Header: &ikev2.IKEHeader{
			SPIi:         s.spii,
			SPIr:         0,
			Version:      ikev2.VersionIKEv2,
			ExchangeType: ikev2.ExchangeIKE_SA_INIT,
			Flags:        ikev2.FlagInitiator,
			MessageID:    0,
		},
		Payloads: payloads,
	}
	encoded, err := packet.Encode()
	if err != nil {
		return nil, err
	}
	s.msgBuffer = clone(encoded)
	return encoded, nil
}

func (s *Session) buildIKEAuthInitPacket() ([]byte, error) {
	payloads, err := s.buildIKEAuthInitPayloads()
	if err != nil {
		return nil, err
	}
	return s.buildEncryptedPacket(ikev2.ExchangeIKE_AUTH, 1, payloads)
}

func (s *Session) buildIKEAuthInitPayloads() ([]ikev2.Payload, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	identity := s.currentEAPIdentity()
	if identity == "" {
		return nil, errors.New("IKE_AUTH identity unavailable")
	}
	cp := s.buildCPRequestPayload()
	spi := s.ensureChildSPIi()
	proposals := s.cfg.ESPProposals
	if len(proposals) == 0 {
		proposals = DefaultESPProposals
	}
	sa, err := buildESPProposalsWithSPI(spi, proposals)
	if err != nil {
		return nil, err
	}
	selectors := buildTrafficSelectorsForIPStack(s.configuredIPStack())
	// IDr = the configured APN as FQDN; the ePDG uses it to select the PDN. Many
	// ePDGs reject an IKE_AUTH request that omits IDr (binary buildIKEAuthInit-
	// Payloads 0x133b360 places it at index 1, IDType FQDN). VoWiFi IMS APN.
	apn := strings.TrimSpace(s.cfg.APN)
	if apn == "" {
		apn = "ims"
	}
	return []ikev2.Payload{
		&ikev2.EncryptedPayloadID{PayloadType: ikev2.PayloadIDi, IDType: ikev2.IDTypeRFC822Addr, Data: []byte(identity)},
		&ikev2.EncryptedPayloadID{PayloadType: ikev2.PayloadIDr, IDType: ikev2.IDTypeFQDN, Data: []byte(apn)},
		cp,
		sa,
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSi, Selectors: cloneTrafficSelectors(selectors)},
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSr, Selectors: cloneTrafficSelectors(selectors)},
		// Status notifies mirror the binary's IKE_AUTH set (all ProtocolID 0 except
		// EAP_ONLY which is ProtocolID 1, all empty data).
		&ikev2.EncryptedPayloadNotify{ProtocolID: ikev2.ProtocolIKE, NotifyType: ikev2.NotifyEAPOnlyAuthentication},
		&ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyMOBIKESupported},
		&ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyVendorStatus16410},
		&ikev2.EncryptedPayloadNotify{NotifyType: ikev2.NotifyInitialContact},
	}, nil
}

func (s *Session) buildCPRequestPayload() *ikev2.EncryptedPayloadCP {
	return &ikev2.EncryptedPayloadCP{
		ConfigType: ikev2.CP_CFG_REQUEST,
		Attributes: cpRequestAttributesForIPStack(s.configuredIPStack()),
	}
}

func (s *Session) configuredIPStack() string {
	if s == nil || s.cfg == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(s.cfg.IPStack))
}

func (s *Session) ensureChildSPIi() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.childSPIi == 0 {
		s.childSPIi = randomUint32()
	}
	return s.childSPIi
}

func buildESPProposalsWithSPI(spi uint32, proposals []string) (*ikev2.EncryptedPayloadSA, error) {
	if spi == 0 {
		return nil, errors.New("ESP initiator SPI unavailable")
	}
	sa := ikev2.CreateMultiProposalESP(proposals...)
	if sa == nil || len(sa.Proposals) == 0 {
		return nil, errors.New("ESP proposals unavailable")
	}
	var spiBytes [4]byte
	binary.BigEndian.PutUint32(spiBytes[:], spi)
	for i := range sa.Proposals {
		sa.Proposals[i].SPI = clone(spiBytes[:])
	}
	return sa, nil
}

func buildIKEProposalsWithSPI(spi uint64, proposals []string) (*ikev2.EncryptedPayloadSA, error) {
	if spi == 0 {
		return nil, errors.New("IKE initiator SPI unavailable")
	}
	sa, err := ikev2.CreateMultiProposalIKE(proposals...)
	if err != nil {
		return nil, err
	}
	if sa == nil || len(sa.Proposals) == 0 {
		return nil, errors.New("IKE proposals unavailable")
	}
	var spiBytes [8]byte
	binary.BigEndian.PutUint64(spiBytes[:], spi)
	for i := range sa.Proposals {
		sa.Proposals[i].SPI = clone(spiBytes[:])
	}
	return sa, nil
}

const (
	cpAttrInternalIPv4PCSCF uint16 = 20
	cpAttrInternalIPv6PCSCF uint16 = 21
	cpAttr3GPPIPv6Prefix    uint16 = 16390
)

func cpRequestAttributesForIPStack(ipStack string) []ikev2.CPAttribute {
	ipStack = strings.ToLower(strings.TrimSpace(ipStack))
	ipv4Attrs := []ikev2.CPAttribute{
		{Type: ikev2.CPAttrInternalIPv4Address},
		{Type: ikev2.CPAttrInternalIPv4DNS},
		{Type: cpAttrInternalIPv4PCSCF},
	}
	ipv6Prefix := make([]byte, 17)
	ipv6Prefix[16] = 64
	ipv6Attrs := []ikev2.CPAttribute{
		{Type: ikev2.CPAttrInternalIPv6Address, Value: ipv6Prefix},
		{Type: ikev2.CPAttrInternalIPv6DNS},
		{Type: cpAttrInternalIPv6PCSCF},
		{Type: cpAttr3GPPIPv6Prefix},
	}
	switch ipStack {
	case "ipv4":
		return ipv4Attrs
	case "ipv6":
		return ipv6Attrs
	default:
		return append(ipv4Attrs, ipv6Attrs...)
	}
}

func buildTrafficSelectorsForIPStack(ipStack string) []ikev2.TrafficSelector {
	ipStack = strings.ToLower(strings.TrimSpace(ipStack))
	v4 := ikev2.NewTrafficSelectorIPV4(net.IPv4(0, 0, 0, 0), net.IPv4(255, 255, 255, 255), 0, 0xffff, 0)
	v6Start := make(net.IP, net.IPv6len)
	v6End := make(net.IP, net.IPv6len)
	for i := range v6End {
		v6End[i] = 0xff
	}
	v6 := ikev2.NewTrafficSelectorIPV6(v6Start, v6End, 0, 0xffff, 0)
	switch ipStack {
	case "ipv4":
		return []ikev2.TrafficSelector{v4}
	case "ipv6":
		return []ikev2.TrafficSelector{v6}
	default:
		return []ikev2.TrafficSelector{v4, v6}
	}
}

func cloneTrafficSelectors(in []ikev2.TrafficSelector) []ikev2.TrafficSelector {
	out := make([]ikev2.TrafficSelector, len(in))
	for i, ts := range in {
		out[i] = ts
		out[i].StartAddr = clone(ts.StartAddr)
		out[i].EndAddr = clone(ts.EndAddr)
	}
	return out
}

func (s *Session) buildIKEAuthFinalPacket(messageID uint32) ([]byte, error) {
	payloads, err := s.buildIKEAuthFinalPayloads()
	if err != nil {
		return nil, err
	}
	return s.buildEncryptedPacket(ikev2.ExchangeIKE_AUTH, messageID, payloads)
}

func (s *Session) buildIKEAuthFinalPayloads() ([]ikev2.Payload, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	identity := s.currentIKEIdentity()
	if identity == "" {
		return nil, errors.New("IKE_AUTH identity unavailable")
	}
	authData, err := s.computeIKEAuthData(true, encodeIDPayloadBody(ikev2.IDTypeRFC822Addr, []byte(identity)))
	if err != nil {
		return nil, err
	}
	return []ikev2.Payload{
		&ikev2.EncryptedPayloadAuth{Method: ikev2.AuthMethodSharedKeyMIC, Data: authData},
	}, nil
}

func (s *Session) verifyResponderAuth(auth *ikev2.EncryptedPayloadAuth, idr *ikev2.EncryptedPayloadID) error {
	if s == nil {
		return ErrNotImplemented
	}
	if auth == nil {
		s.logResponderAuthMissing()
		return errors.New("ePDG AUTH payload missing")
	}
	if auth.Method != ikev2.AuthMethodSharedKeyMIC {
		return fmt.Errorf("unexpected ePDG AUTH method %d", auth.Method)
	}
	if idr == nil {
		idr = s.cachedResponderIDr()
	}
	if idr == nil {
		return errors.New("ePDG IDr payload missing for AUTH verification")
	}
	idBody, err := idr.Encode()
	if err != nil {
		return err
	}
	want, err := s.computeIKEAuthData(false, idBody)
	if err != nil {
		return err
	}
	if !hmac.Equal(auth.Data, want) {
		return errors.New("ePDG AUTH verification failed")
	}
	s.logResponderAuthVerified()
	return nil
}

func (s *Session) handleIKEAuthFinalResp(data []byte) error {
	if s == nil {
		return ErrNotImplemented
	}
	packet, err := s.decryptAndParse(data)
	if err != nil {
		return err
	}
	return s.handleParsedIKEAuthFinalResp(packet, data)
}

func (s *Session) handleParsedIKEAuthFinalResp(packet *ikev2.IKEPacket, data []byte) error {
	if packet == nil || packet.Header == nil || packet.Header.ExchangeType != ikev2.ExchangeIKE_AUTH {
		return errors.New("unexpected IKE_AUTH final response")
	}

	var idr *ikev2.EncryptedPayloadID
	var auth *ikev2.EncryptedPayloadAuth
	var cp *ikev2.EncryptedPayloadCP
	var sa *ikev2.EncryptedPayloadSA
	var tsi *ikev2.EncryptedPayloadTS
	var tsr *ikev2.EncryptedPayloadTS
	for _, payload := range packet.Payloads {
		switch p := payload.(type) {
		case *ikev2.EncryptedPayloadID:
			if p.PayloadType == ikev2.PayloadIDr {
				idr = p
			}
		case *ikev2.EncryptedPayloadAuth:
			auth = p
		case *ikev2.EncryptedPayloadCP:
			cp = p
		case *ikev2.EncryptedPayloadSA:
			sa = p
		case *ikev2.EncryptedPayloadTS:
			switch p.PayloadType {
			case ikev2.PayloadTSi:
				tsi = p
			case ikev2.PayloadTSr:
				tsr = p
			}
		case *ikev2.EncryptedPayloadNotify:
			if p.NotifyType == ikev2.NotifyCookie {
				return &NegotiationError{Reason: "unexpected cookie in IKE_AUTH final response"}
			}
		}
	}
	if idr != nil {
		s.rememberResponderIDr(idr)
	}
	if err := s.verifyResponderAuth(auth, idr); err != nil {
		return err
	}

	var childSPIr uint32
	if spi, ok := childResponderSPIFromSA(sa); ok {
		childSPIr = spi
	}
	if childSPIr != 0 {
		if err := s.installChildSAs(sa, childSPIr, nil); err != nil {
			return err
		}
	}
	s.mu.Lock()
	if childSPIr != 0 {
		s.childSPIr = childSPIr
	}
	if cp != nil {
		s.cpConfig = ikev2.ParseCPConfig(cp)
	}
	if tsi != nil {
		s.tsi = cloneTrafficSelectors(tsi.Selectors)
	}
	if tsr != nil {
		s.tsr = cloneTrafficSelectors(tsr.Selectors)
	}
	s.respMsgBuffer = clone(data)
	s.established = true
	if s.nextMessageID <= packet.Header.MessageID {
		s.nextMessageID = packet.Header.MessageID + 1
	}
	s.mu.Unlock()
	return nil
}

func childResponderSPIFromSA(sa *ikev2.EncryptedPayloadSA) (uint32, bool) {
	if sa == nil {
		return 0, false
	}
	for _, proposal := range sa.Proposals {
		if proposal.ProtocolID == ikev2.ProtocolESP && len(proposal.SPI) == 4 {
			return binary.BigEndian.Uint32(proposal.SPI), true
		}
	}
	return 0, false
}

func ikeResponderSPIFromSA(sa *ikev2.EncryptedPayloadSA) (uint64, bool) {
	if sa == nil {
		return 0, false
	}
	for _, proposal := range sa.Proposals {
		if proposal.ProtocolID == ikev2.ProtocolIKE && len(proposal.SPI) == 8 {
			return binary.BigEndian.Uint64(proposal.SPI), true
		}
	}
	return 0, false
}

type childSAKeySpec struct {
	encKeyLen   int
	integKeyLen int
	encAlg      string
	integAlg    string
	aead        bool
}

func (s *Session) installChildSAs(sa *ikev2.EncryptedPayloadSA, childSPIr uint32, extraSeed []byte) error {
	seed, childSPIi, err := s.childSASeed(extraSeed)
	if err != nil {
		return err
	}
	return s.installChildSAsWithSeed(sa, childSPIi, childSPIr, seed)
}

func (s *Session) installChildSAsWithSeed(sa *ikev2.EncryptedPayloadSA, childSPIi, childSPIr uint32, seed []byte) error {
	if s == nil {
		return ErrNotImplemented
	}
	if childSPIi == 0 {
		return errors.New("Child SA initiator SPI unavailable")
	}
	if childSPIr == 0 {
		return errors.New("Child SA responder SPI unavailable")
	}
	proposal, err := selectedESPProposal(sa)
	if err != nil {
		return err
	}
	spec, err := espChildSAKeySpec(proposal)
	if err != nil {
		return err
	}
	authLifetime := authLifetimeSecondsFromESPProposal(proposal)
	keymat, err := s.deriveChildSAKeyMaterialFromSeed(spec.encKeyLen, spec.integKeyLen, seed)
	if err != nil {
		return err
	}
	defer enginecrypto.Wipe(keymat)
	if len(keymat) != 2*(spec.encKeyLen+spec.integKeyLen) {
		return errors.New("Child SA KEYMAT length mismatch")
	}
	off := 0
	take := func(n int) []byte {
		out := clone(keymat[off : off+n])
		off += n
		return out
	}
	outEnc := take(spec.encKeyLen)
	outInteg := take(spec.integKeyLen)
	inEnc := take(spec.encKeyLen)
	inInteg := take(spec.integKeyLen)

	var childSAOut, childSAIn *ipsec.SecurityAssociation
	if spec.aead {
		childSAOut = ipsec.NewSecurityAssociation(childSPIr, spec.encAlg, outEnc, spec.integAlg, outInteg)
		childSAIn = ipsec.NewSecurityAssociation(childSPIi, spec.encAlg, inEnc, spec.integAlg, inInteg)
	} else {
		childSAOut = ipsec.NewSecurityAssociationCBC(childSPIr, spec.encAlg, outEnc, spec.integAlg, outInteg)
		childSAIn = ipsec.NewSecurityAssociationCBC(childSPIi, spec.encAlg, inEnc, spec.integAlg, inInteg)
	}
	// Inbound SA gets an anti-replay window (RFC 4303 §3.4.3). Size follows the
	// carrier/XFRM config; default 32 when unspecified.
	childSAIn.ReplayWindow = ipsec.NewAntiReplayWindow(s.cfg.ReplayWindow)
	s.mu.Lock()
	s.childSPIi = childSPIi
	s.childSPIr = childSPIr
	s.childSAOut = childSAOut
	s.childSAIn = childSAIn
	if authLifetime > 0 {
		s.authLifetime = authLifetime
	}
	s.mu.Unlock()
	s.logChildSANegotiated(proposal, childSPIi, childSPIr, spec)
	return nil
}

func (s *Session) EncapsulateESP(payload []byte, nextHeader byte) ([]byte, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	s.mu.RLock()
	sa := s.childSAOut
	s.mu.RUnlock()
	if sa == nil {
		return nil, errors.New("outbound Child SA unavailable")
	}
	return ipsec.EncapsulateWithNextHeader(sa, payload, nextHeader)
}

func (s *Session) DecapsulateESP(packet []byte) ([]byte, byte, error) {
	if s == nil {
		return nil, 0, ErrNotImplemented
	}
	s.mu.RLock()
	sa := s.childSAIn
	s.mu.RUnlock()
	if sa == nil {
		return nil, 0, errors.New("inbound Child SA unavailable")
	}
	return ipsec.DecapsulateWithNextHeader(sa, packet)
}

func (s *Session) SendESP(payload []byte, nextHeader byte) error {
	packet, err := s.EncapsulateESP(payload, nextHeader)
	if err != nil {
		return err
	}
	s.mu.RLock()
	socket := s.socket
	s.mu.RUnlock()
	if socket == nil {
		return errors.New("ESP socket unavailable")
	}
	return socket.SendESP(packet)
}

func (s *Session) ReceiveESP(ctx context.Context) ([]byte, byte, error) {
	if s == nil {
		return nil, 0, ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.RLock()
	socket := s.socket
	s.mu.RUnlock()
	if socket == nil {
		return nil, 0, errors.New("ESP socket unavailable")
	}
	packet, err := socket.ReceiveESP(ctx)
	if err != nil {
		return nil, 0, err
	}
	return s.DecapsulateESP(packet.Data)
}

func (s *Session) InnerPacketEndpoint() InnerPacketEndpoint {
	if s == nil {
		return nil
	}
	s.innerPacketMu.RLock()
	defer s.innerPacketMu.RUnlock()
	return s.innerPacket
}

func (s *Session) startEstablishedDataPlane(ctx context.Context) error {
	switch s.dataplaneMode() {
	case DataplaneModeXFRM, "kernel", "tun":
		return s.setupXFRMDataPlane(ctx)
	default:
		return s.startUserspaceDataPlane(ctx)
	}
}

func (s *Session) dataplaneMode() string {
	if s == nil || s.cfg == nil {
		return DataplaneModeUserspace
	}
	mode := strings.ToLower(strings.TrimSpace(s.cfg.DataplaneMode))
	if mode == "" {
		mode = DataplaneModeUserspace
	}
	return mode
}

func (s *Session) setupXFRMDataPlane(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	localIP, localPort, remoteIP, remotePort, err := s.resolveXFRMOuterTuple()
	if err != nil {
		return err
	}
	s.mu.RLock()
	childSAOut := cloneSecurityAssociation(s.childSAOut)
	childSAIn := cloneSecurityAssociation(s.childSAIn)
	childSPIi := s.childSPIi
	childSPIr := s.childSPIr
	cpConfig := cloneCPConfig(s.cpConfig)
	tsi := cloneTrafficSelectors(s.tsi)
	tsr := cloneTrafficSelectors(s.tsr)
	s.mu.RUnlock()
	if childSAOut == nil || childSAIn == nil || childSPIi == 0 || childSPIr == 0 {
		return errors.New("Child SA unavailable for XFRM data plane")
	}
	ifID := s.xfrmInterfaceID()
	reqID := ifID
	if reqID == 0 {
		reqID = int(childSPIi)
	}
	mgr := s.newXFRMManager()
	ifaceName := s.xfrmInterfaceName()
	if ifaceName != "" {
		if err := mgr.AddXFRMInterface(ifaceName, ifID, strings.TrimSpace(s.cfg.XFRMParentInterface)); err != nil {
			_ = mgr.Cleanup()
			return err
		}
	}
	outSA, err := xfrmSAConfigFromSA(childSAOut, localIP, remoteIP, childSPIr, reqID, ifID, localPort, remotePort, s.cfg.XFRMMark, s.cfg.ReplayWindow)
	if err != nil {
		_ = mgr.Cleanup()
		return err
	}
	inSA, err := xfrmSAConfigFromSA(childSAIn, remoteIP, localIP, childSPIi, reqID, ifID, remotePort, localPort, s.cfg.XFRMMark, s.cfg.ReplayWindow)
	if err != nil {
		_ = mgr.Cleanup()
		return err
	}
	if err := mgr.AddSA(inSA); err != nil {
		_ = mgr.Cleanup()
		return err
	}
	if err := mgr.AddSA(outSA); err != nil {
		_ = mgr.Cleanup()
		return err
	}
	policies := buildXFRMPolicies(cpConfig, tsi, tsr, localIP, remoteIP, childSPIi, childSPIr, reqID, ifID, s.cfg.XFRMMark)
	for _, policy := range policies {
		if err := mgr.AddSP(policy); err != nil {
			_ = mgr.Cleanup()
			return err
		}
	}
	if ifaceName != "" {
		if err := s.applyNetworkConfigOnTUN(ifaceName); err != nil {
			_ = mgr.Cleanup()
			return err
		}
	}
	s.mu.Lock()
	old := s.xfrmMgr
	s.xfrmMgr = mgr
	s.xfrmIfID = ifID
	s.xfrmLocalIP = cloneIP(localIP)
	s.xfrmRemoteIP = cloneIP(remoteIP)
	s.xfrmLocalPort = localPort
	s.xfrmRemotePort = remotePort
	s.xfrmPolicies = append([]driver.XFRMSPConfig(nil), policies...)
	s.mu.Unlock()
	if old != nil {
		_ = old.Cleanup()
	}
	if err := s.startXFRMExpireMonitor(ctx); err != nil {
		return err
	}
	return nil
}

func (s *Session) startUserspaceDataPlane(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	if s.shouldUseTUNDataPlane() {
		return s.startTUNDataPlane(ctx)
	}
	endpoint := newUserspaceInnerPacketEndpoint(s)
	s.innerPacketMu.Lock()
	old := s.innerPacket
	s.innerPacket = endpoint
	s.innerPacketMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	endpoint.start(ctx)
	s.logUserspaceDataPlaneStarted()
	return nil
}

func (s *Session) stopDataPlane() {
	if s == nil {
		return
	}
	s.innerPacketMu.Lock()
	endpoint := s.innerPacket
	s.innerPacket = nil
	s.innerPacketMu.Unlock()
	if endpoint != nil {
		_ = endpoint.Close()
	}
	s.mu.Lock()
	cancel := s.dataPlaneCancel
	s.dataPlaneCancel = nil
	xfrmExpireCancel := s.xfrmExpireCancel
	s.xfrmExpireCancel = nil
	netUndos := append([]func() error(nil), s.netUndos...)
	s.netUndos = nil
	xfrmMgr := s.xfrmMgr
	s.xfrmMgr = nil
	s.xfrmPolicies = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if xfrmExpireCancel != nil {
		xfrmExpireCancel()
	}
	runDataPlaneCleanups(netUndos)
	if xfrmMgr != nil {
		_ = xfrmMgr.Cleanup()
	}
}

func (s *Session) newXFRMManager() *driver.XFRMManager {
	if s == nil || s.cfg == nil {
		return driver.NewXFRMManager()
	}
	if s.cfg.XFRMOps != nil {
		return driver.NewXFRMManager(s.cfg.XFRMOps)
	}
	if mgr, ok := s.cfg.NetTools.(*driver.XFRMManager); ok && mgr != nil {
		return mgr
	}
	if ops, ok := s.cfg.NetTools.(driver.XFRMOps); ok && ops != nil {
		return driver.NewXFRMManager(ops)
	}
	return driver.NewXFRMManager()
}

func (s *Session) shouldUseTUNDataPlane() bool {
	return s != nil && s.cfg != nil && (s.cfg.TUNFactory != nil || strings.TrimSpace(s.cfg.TUNName) != "")
}

func (s *Session) startTUNDataPlane(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	tun, err := s.newTUNDevice()
	if err != nil {
		return err
	}
	if err := s.applyNetworkConfigOnTUN(tun.DeviceName()); err != nil {
		_ = tun.Close()
		return err
	}
	loopCtx, cancel := context.WithCancel(ctx)
	endpoint := newTUNInnerPacketEndpoint(s, tun, cancel)
	s.innerPacketMu.Lock()
	old := s.innerPacket
	s.innerPacket = endpoint
	s.innerPacketMu.Unlock()
	s.mu.Lock()
	oldCancel := s.dataPlaneCancel
	s.dataPlaneCancel = cancel
	s.mu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	if old != nil {
		_ = old.Close()
	}
	endpoint.start(loopCtx)
	return nil
}

func (s *Session) newTUNDevice() (TUN, error) {
	if s == nil || s.cfg == nil {
		return nil, ErrNotImplemented
	}
	name := strings.TrimSpace(s.cfg.TUNName)
	if s.cfg.TUNFactory != nil {
		return s.cfg.TUNFactory(name)
	}
	return driver.NewTUNDevice(name)
}

func (s *Session) applyNetworkConfigOnTUN(ifName string) error {
	if s == nil {
		return ErrNotImplemented
	}
	ifName = strings.TrimSpace(ifName)
	if ifName == "" {
		return errors.New("TUN interface name unavailable")
	}
	s.mu.RLock()
	cpConfig := cloneCPConfig(s.cpConfig)
	tsi := cloneTrafficSelectors(s.tsi)
	tsr := cloneTrafficSelectors(s.tsr)
	s.mu.RUnlock()
	addresses := localInnerNetworks(cpConfig, tsi)
	routes := trafficSelectorNetworks(tsr)
	if len(routes) == 0 {
		routes = defaultRemoteNetworksFor(addresses)
	}
	cfg := driver.LinkConfig{
		Name:      ifName,
		MTU:       s.cfg.TUNMTU,
		Addresses: cloneIPNets(addresses),
		Routes:    cloneIPNets(routes),
	}
	cleanup, err := s.linkConfigurator().ConfigureLink(cfg)
	if err != nil {
		return err
	}
	if cleanup != nil {
		s.mu.Lock()
		s.netUndos = append(s.netUndos, cleanup)
		s.mu.Unlock()
	}
	return nil
}

func (s *Session) linkConfigurator() driver.LinkConfigurator {
	if s != nil && s.cfg != nil {
		if cfg, ok := s.cfg.NetTools.(driver.LinkConfigurator); ok && cfg != nil {
			return cfg
		}
	}
	return driver.NetTools{}
}

func (s *Session) xfrmExpireMonitor() driver.XFRMExpireMonitor {
	if s != nil && s.cfg != nil {
		if mon, ok := s.cfg.NetTools.(driver.XFRMExpireMonitor); ok && mon != nil {
			return mon
		}
	}
	return driver.NetTools{}
}

func (s *Session) startXFRMExpireMonitor(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	monitorCtx, cancel := context.WithCancel(ctx)
	events, errs, err := s.xfrmExpireMonitor().MonitorXFRMExpires(monitorCtx)
	if err != nil {
		cancel()
		return err
	}
	s.mu.Lock()
	oldCancel := s.xfrmExpireCancel
	s.xfrmExpireCancel = cancel
	s.mu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	go s.runXFRMExpireMonitor(monitorCtx, events, errs)
	return nil
}

func (s *Session) runXFRMExpireMonitor(ctx context.Context, events <-chan driver.XFRMExpireEvent, errs <-chan error) {
	for {
		select {
		case event, ok := <-events:
			if !ok {
				return
			}
			s.handleXFRMExpireEvent(ctx, event)
		case err, ok := <-errs:
			if !ok {
				errs = nil
				continue
			}
			if err != nil {
				// Transient netlink error: log and keep monitoring. The previous
				// `return` killed the monitor permanently on the first error,
				// silently disabling soft/hard-expire-driven rekey for the rest
				// of the session.
				s.logger.Warn("xfrm expire monitor error", zap.Error(err))
				continue
			}
		case <-ctx.Done():
			return
		}
	}
}

func (s *Session) handleXFRMExpireEvent(ctx context.Context, event driver.XFRMExpireEvent) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	childSPIi := s.childSPIi
	childSPIr := s.childSPIr
	s.mu.RUnlock()
	if event.SPI != childSPIi && event.SPI != childSPIr {
		return false
	}
	// A soft expire is the kernel's "rekey soon" hint; waiting for the hard
	// expire risks an SA going dead under traffic before rekey completes. Trigger
	// rekey on both — RekeyChildSA's rekeyMu + 30s dedupe collapses a soft+hard
	// pair into a single rekey.
	if event.Hard {
		atomicAddUint64(&s.xfrmHardExpires, 1)
	} else {
		atomicAddUint64(&s.xfrmSoftExpires, 1)
	}
	go func() { _ = s.RekeyChildSA(ctx) }()
	return true
}

func (s *Session) xfrmInterfaceID() int {
	if s == nil || s.cfg == nil {
		return 1
	}
	if s.cfg.XFRMIfID != 0 {
		return s.cfg.XFRMIfID
	}
	ifID := int(s.spii & 0x7fffffff)
	if ifID == 0 {
		ifID = 1
	}
	return ifID
}

func (s *Session) xfrmInterfaceName() string {
	if s == nil || s.cfg == nil {
		return "xfrm-vowifi"
	}
	if name := strings.TrimSpace(s.cfg.XFRMInterfaceName); name != "" {
		return name
	}
	return fmt.Sprintf("xfrm%x", s.spii&0xfffffff)
}

func (s *Session) resolveXFRMOuterTuple() (net.IP, int, net.IP, int, error) {
	if s == nil || s.cfg == nil {
		return nil, 0, nil, 0, ErrNotImplemented
	}
	localIP, localPort := udpIPPort(s.cfg.LocalAddr)
	remoteIP, remotePort := udpIPPort(s.cfg.RemoteAddr)
	s.mu.RLock()
	socket := s.socket
	s.mu.RUnlock()
	if socket != nil {
		if len(localIP) == 0 || localIP.IsUnspecified() {
			localIP = cloneIP(socket.LocalIP())
		}
		if localPort == 0 {
			localPort = socket.LocalPort()
		}
		if len(remoteIP) == 0 {
			remoteIP = cloneIP(socket.RemoteIP())
		}
		if remotePort == 0 {
			remotePort = socket.RemotePort()
		}
	}
	if len(localIP) == 0 {
		return nil, 0, nil, 0, errors.New("XFRM local outer address unavailable")
	}
	if len(remoteIP) == 0 {
		return nil, 0, nil, 0, errors.New("XFRM remote outer address unavailable")
	}
	return localIP, localPort, remoteIP, remotePort, nil
}

func udpIPPort(addr string) (net.IP, int) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, 0
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, 0
	}
	return cloneIP(udpAddr.IP), udpAddr.Port
}

func runDataPlaneCleanups(undos []func() error) error {
	var firstErr error
	for i := len(undos) - 1; i >= 0; i-- {
		if err := undos[i](); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func xfrmSAConfigFromSA(sa *ipsec.SecurityAssociation, src, dst net.IP, spi uint32, reqID, ifID, localPort, remotePort int, mark uint32, replay int) (driver.XFRMSAConfig, error) {
	if sa == nil {
		return driver.XFRMSAConfig{}, errors.New("nil Child SA")
	}
	cfg := driver.XFRMSAConfig{
		Src:        cloneIP(src),
		Dst:        cloneIP(dst),
		SPI:        spi,
		ReqID:      reqID,
		IfID:       ifID,
		Mark:       mark,
		OutputMark: mark,
		Mode:       "transport",
		Protocol:   "esp",
		EncKey:     clone(sa.EncryptionKey),
		AuthKey:    clone(sa.IntegrityKey),
		Replay:     replay,
		LocalPort:  localPort,
		RemotePort: remotePort,
	}
	if cfg.Replay == 0 {
		cfg.Replay = 32
	}
	if sa.IsAEAD {
		aead, err := xfrmAEADAlgo(sa)
		if err != nil {
			return driver.XFRMSAConfig{}, err
		}
		cfg.Aead = aead
		return cfg, nil
	}
	crypt, err := xfrmCryptAlgo(sa)
	if err != nil {
		return driver.XFRMSAConfig{}, err
	}
	auth, err := xfrmAuthAlgo(sa)
	if err != nil {
		return driver.XFRMSAConfig{}, err
	}
	cfg.Crypt = crypt
	cfg.Auth = auth
	return cfg, nil
}

func xfrmCryptAlgo(sa *ipsec.SecurityAssociation) (*driver.XFRMCryptAlgo, error) {
	switch fmt.Sprint(sa.EncryptionAlg) {
	case "aes-cbc":
		return &driver.XFRMCryptAlgo{Name: "cbc(aes)", KeyBits: len(sa.EncryptionKey) * 8}, nil
	default:
		return nil, fmt.Errorf("unsupported XFRM Child SA encryption algorithm %v", sa.EncryptionAlg)
	}
}

func xfrmAuthAlgo(sa *ipsec.SecurityAssociation) (*driver.XFRMAuthAlgo, error) {
	keyBits := len(sa.IntegrityKey) * 8
	label, _ := sa.IntegrityAlg.(string)
	switch label {
	case "hmac-sha1-96":
		return &driver.XFRMAuthAlgo{Name: "hmac(sha1)", KeyBits: keyBits, TruncateBits: 96}, nil
	case "hmac-sha256-128":
		return &driver.XFRMAuthAlgo{Name: "hmac(sha256)", KeyBits: keyBits, TruncateBits: 128}, nil
	case "hmac-sha384-192":
		return &driver.XFRMAuthAlgo{Name: "hmac(sha384)", KeyBits: keyBits, TruncateBits: 192}, nil
	case "hmac-sha512-256":
		return &driver.XFRMAuthAlgo{Name: "hmac(sha512)", KeyBits: keyBits, TruncateBits: 256}, nil
	default:
		return nil, fmt.Errorf("unsupported XFRM Child SA integrity algorithm %q", label)
	}
}

func xfrmAEADAlgo(sa *ipsec.SecurityAssociation) (*driver.XFRMAeadAlgo, error) {
	switch fmt.Sprint(sa.EncryptionAlg) {
	case "aes-gcm-16":
		return &driver.XFRMAeadAlgo{Name: "rfc4106(gcm(aes))", KeyBits: len(sa.EncryptionKey) * 8, ICVBits: sa.ICVLength * 8}, nil
	default:
		return nil, fmt.Errorf("unsupported XFRM Child SA AEAD algorithm %v", sa.EncryptionAlg)
	}
}

func buildXFRMPolicies(cp ikev2.CPConfig, tsi, tsr []ikev2.TrafficSelector, localOuter, remoteOuter net.IP, childSPIi, childSPIr uint32, reqID, ifID int, mark uint32) []driver.XFRMSPConfig {
	localNets := localInnerNetworks(cp, tsi)
	remoteNets := trafficSelectorNetworks(tsr)
	if len(remoteNets) == 0 {
		remoteNets = defaultRemoteNetworksFor(localNets)
	}
	var policies []driver.XFRMSPConfig
	for _, localNet := range localNets {
		for _, remoteNet := range remoteNets {
			if ipNetFamily(localNet) != ipNetFamily(remoteNet) {
				continue
			}
			policies = append(policies,
				driver.XFRMSPConfig{
					Src:      cloneIPNet(localNet),
					Dst:      cloneIPNet(remoteNet),
					Dir:      "out",
					Protocol: "esp",
					ReqID:    reqID,
					IfID:     ifID,
					Mark:     mark,
					Mode:     "transport",
					TmplSrc:  cloneIP(localOuter),
					TmplDst:  cloneIP(remoteOuter),
					TmplSPI:  childSPIr,
				},
				driver.XFRMSPConfig{
					Src:      cloneIPNet(remoteNet),
					Dst:      cloneIPNet(localNet),
					Dir:      "in",
					Protocol: "esp",
					ReqID:    reqID,
					IfID:     ifID,
					Mark:     mark,
					Mode:     "transport",
					TmplSrc:  cloneIP(remoteOuter),
					TmplDst:  cloneIP(localOuter),
					TmplSPI:  childSPIi,
				},
			)
		}
	}
	return policies
}

func localInnerNetworks(cp ikev2.CPConfig, tsi []ikev2.TrafficSelector) []*net.IPNet {
	var nets []*net.IPNet
	for _, ip := range cp.IPv4Addrs {
		if v4 := ip.To4(); v4 != nil {
			nets = append(nets, &net.IPNet{IP: cloneIP(v4), Mask: net.CIDRMask(32, 32)})
		}
	}
	for _, ip := range cp.IPv6Addrs {
		if v6 := ip.To16(); v6 != nil && ip.To4() == nil {
			nets = append(nets, &net.IPNet{IP: cloneIP(v6), Mask: net.CIDRMask(128, 128)})
		}
	}
	if len(nets) > 0 {
		return nets
	}
	return trafficSelectorNetworks(tsi)
}

func trafficSelectorNetworks(selectors []ikev2.TrafficSelector) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(selectors))
	for _, ts := range selectors {
		if n := trafficSelectorNetwork(ts); n != nil {
			nets = append(nets, n)
		}
	}
	return nets
}

func trafficSelectorNetwork(ts ikev2.TrafficSelector) *net.IPNet {
	switch ts.Type {
	case ikev2.TSIPv4AddrRange:
		start := ts.StartAddr.To4()
		end := ts.EndAddr.To4()
		if start == nil || end == nil {
			return nil
		}
		if start.Equal(end) {
			return &net.IPNet{IP: cloneIP(start), Mask: net.CIDRMask(32, 32)}
		}
		if start.Equal(net.IPv4(0, 0, 0, 0)) && end.Equal(net.IPv4(255, 255, 255, 255)) {
			return &net.IPNet{IP: net.IPv4(0, 0, 0, 0), Mask: net.CIDRMask(0, 32)}
		}
		return &net.IPNet{IP: net.IPv4(0, 0, 0, 0), Mask: net.CIDRMask(0, 32)}
	case ikev2.TSIPv6AddrRange:
		start := ts.StartAddr.To16()
		end := ts.EndAddr.To16()
		if start == nil || end == nil {
			return nil
		}
		if start.Equal(end) {
			return &net.IPNet{IP: cloneIP(start), Mask: net.CIDRMask(128, 128)}
		}
		if start.Equal(net.IPv6zero) && end.Equal(net.ParseIP("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")) {
			return &net.IPNet{IP: cloneIP(net.IPv6zero), Mask: net.CIDRMask(0, 128)}
		}
		return &net.IPNet{IP: cloneIP(net.IPv6zero), Mask: net.CIDRMask(0, 128)}
	default:
		return nil
	}
}

func defaultRemoteNetworksFor(localNets []*net.IPNet) []*net.IPNet {
	seen4, seen6 := false, false
	var out []*net.IPNet
	for _, n := range localNets {
		switch ipNetFamily(n) {
		case 4:
			if !seen4 {
				out = append(out, &net.IPNet{IP: net.IPv4(0, 0, 0, 0), Mask: net.CIDRMask(0, 32)})
				seen4 = true
			}
		case 6:
			if !seen6 {
				out = append(out, &net.IPNet{IP: cloneIP(net.IPv6zero), Mask: net.CIDRMask(0, 128)})
				seen6 = true
			}
		}
	}
	return out
}

func ipNetFamily(n *net.IPNet) int {
	if n == nil {
		return 0
	}
	if n.IP.To4() != nil {
		return 4
	}
	if n.IP.To16() != nil {
		return 6
	}
	return 0
}

func cloneSecurityAssociation(sa *ipsec.SecurityAssociation) *ipsec.SecurityAssociation {
	if sa == nil {
		return nil
	}
	return &ipsec.SecurityAssociation{
		SPI:            sa.SPI,
		EncryptionAlg:  sa.EncryptionAlg,
		EncryptionKey:  clone(sa.EncryptionKey),
		IntegrityAlg:   sa.IntegrityAlg,
		IntegrityKey:   clone(sa.IntegrityKey),
		SequenceNumber: sa.SequenceNumber,
		IsAEAD:         sa.IsAEAD,
		ICVLength:      sa.ICVLength,
	}
}

func cloneCPConfig(cfg ikev2.CPConfig) ikev2.CPConfig {
	out := ikev2.CPConfig{
		IPv4Addrs: make([]net.IP, 0, len(cfg.IPv4Addrs)),
		IPv6Addrs: make([]net.IP, 0, len(cfg.IPv6Addrs)),
		DNS:       make([]net.IP, 0, len(cfg.DNS)),
		Raw:       append([]ikev2.CPAttribute(nil), cfg.Raw...),
	}
	for _, ip := range cfg.IPv4Addrs {
		out.IPv4Addrs = append(out.IPv4Addrs, cloneIP(ip))
	}
	for _, ip := range cfg.IPv6Addrs {
		out.IPv6Addrs = append(out.IPv6Addrs, cloneIP(ip))
	}
	for _, ip := range cfg.DNS {
		out.DNS = append(out.DNS, cloneIP(ip))
	}
	return out
}

func cloneIP(ip net.IP) net.IP {
	if len(ip) == 0 {
		return nil
	}
	out := make(net.IP, len(ip))
	copy(out, ip)
	return out
}

func cloneIPNet(n *net.IPNet) *net.IPNet {
	if n == nil {
		return nil
	}
	return &net.IPNet{IP: cloneIP(n.IP), Mask: append(net.IPMask(nil), n.Mask...)}
}

func cloneIPNets(in []*net.IPNet) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(in))
	for _, n := range in {
		if n != nil {
			out = append(out, cloneIPNet(n))
		}
	}
	return out
}

func newUserspaceInnerPacketEndpoint(s *Session) *userspaceInnerPacketEndpoint {
	return &userspaceInnerPacketEndpoint{
		session: s,
		inbound: make(chan []byte, 128),
		done:    make(chan struct{}),
	}
}

func (e *userspaceInnerPacketEndpoint) start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	go e.readOuterESP(ctx)
}

func (e *userspaceInnerPacketEndpoint) WritePacket(ctx context.Context, packet []byte) error {
	if e == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.closeMu.RLock()
	if e.closed {
		e.closeMu.RUnlock()
		return context.Canceled
	}
	defer e.closeMu.RUnlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	atomicAddUint64(&e.stats.outboundPackets, 1)
	atomicStoreUint64(&e.stats.lastOutboundLen, uint64(len(packet)))
	err := e.session.SendESP(packet, innerPacketNextHeader(packet))
	if err != nil {
		if errors.Is(err, context.Canceled) {
			atomicAddUint64(&e.stats.saMisses, 1)
		} else {
			atomicAddUint64(&e.stats.encapsulationErrors, 1)
			atomicAddUint64(&e.stats.sendErrors, 1)
		}
		return err
	}
	return nil
}

func (e *userspaceInnerPacketEndpoint) ReadPacket(ctx context.Context) ([]byte, error) {
	if e == nil {
		return nil, ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if e.isClosed() {
		return nil, context.Canceled
	}
	select {
	case packet := <-e.inbound:
		if e.isClosed() {
			return nil, context.Canceled
		}
		return clone(packet), nil
	case <-e.done:
		return nil, context.Canceled
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *userspaceInnerPacketEndpoint) Close() error {
	if e == nil {
		return nil
	}
	e.closeMu.Lock()
	defer e.closeMu.Unlock()
	if !e.closed {
		e.closed = true
		close(e.done)
	}
	return nil
}

func (e *userspaceInnerPacketEndpoint) isClosed() bool {
	if e == nil {
		return true
	}
	e.closeMu.RLock()
	defer e.closeMu.RUnlock()
	return e.closed
}

func (e *userspaceInnerPacketEndpoint) Snapshot() InnerPacketSnapshot {
	if e == nil {
		return InnerPacketSnapshot{}
	}
	return e.stats.innerPacketSnapshot()
}

func (e *userspaceInnerPacketEndpoint) readOuterESP(ctx context.Context) {
	for {
		e.session.mu.RLock()
		socket := e.session.socket
		e.session.mu.RUnlock()
		if socket == nil {
			atomicAddUint64(&e.stats.decapsulationErrors, 1)
			return
		}
		select {
		case pkt, ok := <-socket.ESPPackets():
			if !ok {
				return
			}
			packet, _, err := e.session.DecapsulateESP(pkt.Data)
			if err != nil {
				atomicAddUint64(&e.stats.decapsulationErrors, 1)
				continue
			}
			e.handleOuterESP(packet)
		case <-e.done:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (e *userspaceInnerPacketEndpoint) handleOuterESP(packet []byte) {
	if e == nil {
		return
	}
	atomicStoreUint64(&e.stats.lastInboundLen, uint64(len(packet)))
	out := clone(packet)
	select {
	case e.inbound <- out:
		atomicAddUint64(&e.stats.inboundPackets, 1)
	case <-e.done:
		atomicAddUint64(&e.stats.sendErrors, 1)
	default:
		atomicAddUint64(&e.stats.sendErrors, 1)
	}
}

func newTUNInnerPacketEndpoint(s *Session, tun TUN, cancel context.CancelFunc) *tunInnerPacketEndpoint {
	return &tunInnerPacketEndpoint{
		session: s,
		tun:     tun,
		cancel:  cancel,
		inbound: make(chan []byte, 128),
		done:    make(chan struct{}),
	}
}

func (e *tunInnerPacketEndpoint) start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	go e.readTUN(ctx)
	go e.readOuterESP(ctx)
}

func (e *tunInnerPacketEndpoint) WritePacket(ctx context.Context, packet []byte) error {
	if e == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if e.isClosed() {
		return context.Canceled
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	return e.sendInnerPacket(packet)
}

func (e *tunInnerPacketEndpoint) ReadPacket(ctx context.Context) ([]byte, error) {
	if e == nil {
		return nil, ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if e.isClosed() {
		return nil, context.Canceled
	}
	select {
	case packet := <-e.inbound:
		if e.isClosed() {
			return nil, context.Canceled
		}
		return clone(packet), nil
	case <-e.done:
		return nil, context.Canceled
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *tunInnerPacketEndpoint) Close() error {
	if e == nil {
		return nil
	}
	e.closeMu.Lock()
	defer e.closeMu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	close(e.done)
	if e.cancel != nil {
		e.cancel()
	}
	if e.tun != nil {
		return e.tun.Close()
	}
	return nil
}

func (e *tunInnerPacketEndpoint) isClosed() bool {
	if e == nil {
		return true
	}
	e.closeMu.RLock()
	defer e.closeMu.RUnlock()
	return e.closed
}

func (e *tunInnerPacketEndpoint) Snapshot() InnerPacketSnapshot {
	if e == nil {
		return InnerPacketSnapshot{}
	}
	return e.stats.innerPacketSnapshot()
}

func (e *tunInnerPacketEndpoint) readTUN(ctx context.Context) {
	buf := make([]byte, 65535)
	for {
		if e.isClosed() {
			return
		}
		n, err := e.tun.Read(buf)
		if err != nil {
			select {
			case <-e.done:
			case <-ctx.Done():
			default:
				atomicAddUint64(&e.stats.sendErrors, 1)
			}
			return
		}
		if n == 0 {
			continue
		}
		if err := e.sendInnerPacket(clone(buf[:n])); err != nil {
			continue
		}
	}
}

func (e *tunInnerPacketEndpoint) sendInnerPacket(packet []byte) error {
	atomicAddUint64(&e.stats.outboundPackets, 1)
	atomicStoreUint64(&e.stats.lastOutboundLen, uint64(len(packet)))
	if err := e.session.SendESP(packet, innerPacketNextHeader(packet)); err != nil {
		if errors.Is(err, context.Canceled) {
			atomicAddUint64(&e.stats.saMisses, 1)
		} else {
			atomicAddUint64(&e.stats.encapsulationErrors, 1)
			atomicAddUint64(&e.stats.sendErrors, 1)
		}
		return err
	}
	return nil
}

func (e *tunInnerPacketEndpoint) readOuterESP(ctx context.Context) {
	for {
		e.session.mu.RLock()
		socket := e.session.socket
		e.session.mu.RUnlock()
		if socket == nil {
			atomicAddUint64(&e.stats.decapsulationErrors, 1)
			return
		}
		select {
		case pkt, ok := <-socket.ESPPackets():
			if !ok {
				return
			}
			packet, _, err := e.session.DecapsulateESP(pkt.Data)
			if err != nil {
				atomicAddUint64(&e.stats.decapsulationErrors, 1)
				continue
			}
			e.handleOuterESP(packet)
		case <-e.done:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (e *tunInnerPacketEndpoint) handleOuterESP(packet []byte) {
	if e == nil {
		return
	}
	atomicAddUint64(&e.stats.inboundPackets, 1)
	atomicStoreUint64(&e.stats.lastInboundLen, uint64(len(packet)))
	if _, err := e.tun.Write(packet); err != nil {
		atomicAddUint64(&e.stats.sendErrors, 1)
		return
	}
	out := clone(packet)
	select {
	case e.inbound <- out:
	case <-e.done:
	default:
	}
}

func (s *Session) encapsulateInnerPacket(packet []byte) ([]byte, error) {
	return s.EncapsulateESP(packet, innerPacketNextHeader(packet))
}

func innerPacketNextHeader(packet []byte) byte {
	if len(packet) == 0 {
		return ipsec.NextHeaderNoNext
	}
	switch packet[0] >> 4 {
	case 4:
		return ipsec.NextHeaderIPv4
	case 6:
		return ipsec.NextHeaderIPv6
	default:
		return ipsec.NextHeaderNoNext
	}
}

func (s *dataPlaneRuntimeStats) innerPacketSnapshot() InnerPacketSnapshot {
	if s == nil {
		return InnerPacketSnapshot{}
	}
	return InnerPacketSnapshot{
		InboundPackets:      atomicLoadUint64(&s.inboundPackets),
		OutboundPackets:     atomicLoadUint64(&s.outboundPackets),
		EncapsulationErrors: atomicLoadUint64(&s.encapsulationErrors),
		SAMisses:            atomicLoadUint64(&s.saMisses),
		SendErrors:          atomicLoadUint64(&s.sendErrors),
		DecapsulationErrors: atomicLoadUint64(&s.decapsulationErrors),
		LastInboundLen:      atomicLoadUint64(&s.lastInboundLen),
		LastOutboundLen:     atomicLoadUint64(&s.lastOutboundLen),
	}
}

func atomicAddUint64(addr *uint64, delta uint64) uint64 {
	return atomic.AddUint64(addr, delta)
}

func atomicStoreUint64(addr *uint64, value uint64) {
	atomic.StoreUint64(addr, value)
}

func atomicLoadUint64(addr *uint64) uint64 {
	return atomic.LoadUint64(addr)
}

func selectedESPProposal(sa *ikev2.EncryptedPayloadSA) (ikev2.Proposal, error) {
	if sa == nil {
		return ikev2.Proposal{}, errors.New("Child SA response missing SA payload")
	}
	for _, proposal := range sa.Proposals {
		if proposal.ProtocolID == ikev2.ProtocolESP {
			return proposal, nil
		}
	}
	return ikev2.Proposal{}, errors.New("Child SA response missing ESP proposal")
}

func authLifetimeSecondsFromESPProposal(proposal ikev2.Proposal) int {
	for _, transform := range proposal.Transforms {
		for _, attr := range transform.Attributes {
			if attr.Type != ikev2.Attr3GPPAuthLifetime || len(attr.Data) < 4 {
				continue
			}
			lifetime := binary.BigEndian.Uint32(attr.Data[:4])
			maxInt := int(^uint(0) >> 1)
			if uint64(lifetime) > uint64(maxInt) {
				return maxInt
			}
			return int(lifetime)
		}
	}
	return 0
}

func espChildSAKeySpec(proposal ikev2.Proposal) (childSAKeySpec, error) {
	var encTransform ikev2.Transform
	var hasEnc bool
	var integTransform ikev2.Transform
	var hasInteg bool
	for _, transform := range proposal.Transforms {
		switch transform.Type {
		case ikev2.TransformEncryption:
			encTransform = transform
			hasEnc = true
		case ikev2.TransformIntegrity:
			integTransform = transform
			hasInteg = true
		}
	}
	if !hasEnc {
		return childSAKeySpec{}, errors.New("Child SA ESP proposal missing encryption transform")
	}
	switch encTransform.ID {
	case ikev2.ENCR_AES_CBC:
	case ikev2.ENCR_AES_GCM_16:
	default:
		return childSAKeySpec{}, fmt.Errorf("unsupported Child SA ESP encryption transform %d", encTransform.ID)
	}
	encKeyLen := encryptionKeyLenBytes(encTransform)
	if encKeyLen == 0 {
		return childSAKeySpec{}, errors.New("Child SA ESP encryption key length unavailable")
	}
	if encTransform.ID == ikev2.ENCR_AES_GCM_16 {
		return childSAKeySpec{
			encKeyLen: encKeyLen + 4,
			encAlg:    "aes-gcm-16",
			integAlg:  "none",
			aead:      true,
		}, nil
	}
	if !hasInteg {
		return childSAKeySpec{}, errors.New("Child SA ESP proposal missing integrity transform")
	}
	integKeyLen := integrityKeyLenBytes(integTransform.ID)
	if integKeyLen == 0 {
		return childSAKeySpec{}, fmt.Errorf("unsupported Child SA ESP integrity transform %d", integTransform.ID)
	}
	integAlg, err := espIntegrityAlgLabel(integTransform.ID)
	if err != nil {
		return childSAKeySpec{}, err
	}
	return childSAKeySpec{
		encKeyLen:   encKeyLen,
		integKeyLen: integKeyLen,
		encAlg:      "aes-cbc",
		integAlg:    integAlg,
	}, nil
}

func espIntegrityAlgLabel(id uint16) (string, error) {
	switch id {
	case ikev2.AUTH_HMAC_SHA1_96:
		return "hmac-sha1-96", nil
	case ikev2.AUTH_HMAC_SHA2_256_128:
		return "hmac-sha256-128", nil
	case ikev2.AUTH_HMAC_SHA2_384_192:
		return "hmac-sha384-192", nil
	case ikev2.AUTH_HMAC_SHA2_512_256:
		return "hmac-sha512-256", nil
	default:
		return "", fmt.Errorf("unsupported Child SA ESP integrity transform %d", id)
	}
}

func (s *Session) childSASeed(extraSeed []byte) ([]byte, uint32, error) {
	if s == nil {
		return nil, 0, ErrNotImplemented
	}
	s.mu.RLock()
	ni := clone(s.ni)
	nr := clone(s.nr)
	childSPIi := s.childSPIi
	s.mu.RUnlock()
	if len(ni) == 0 || len(nr) == 0 {
		return nil, 0, errors.New("IKE nonces unavailable for Child SA KEYMAT")
	}
	seed := make([]byte, 0, len(ni)+len(nr)+len(extraSeed))
	seed = append(seed, ni...)
	seed = append(seed, nr...)
	seed = append(seed, extraSeed...)
	return seed, childSPIi, nil
}

func (s *Session) deriveChildSAKeyMaterialFromSeed(encKeyLen, integKeyLen int, seed []byte) ([]byte, error) {
	if encKeyLen <= 0 {
		return nil, errors.New("Child SA encryption key length unavailable")
	}
	if integKeyLen < 0 {
		return nil, errors.New("Child SA integrity key length invalid")
	}
	s.mu.RLock()
	prf := s.prf
	var skd []byte
	if s.keys != nil {
		skd = clone(s.keys.SKD)
	}
	s.mu.RUnlock()
	if prf == nil {
		return nil, errors.New("IKE PRF unavailable for Child SA KEYMAT")
	}
	if len(skd) == 0 {
		return nil, errors.New("SK_d unavailable for Child SA KEYMAT")
	}
	if len(seed) == 0 {
		return nil, errors.New("Child SA KEYMAT seed unavailable")
	}
	totalLen := 2 * (encKeyLen + integKeyLen)
	keymat, err := enginecrypto.PrfPlus(prf, skd, seed, totalLen)
	if err != nil {
		return nil, err
	}
	return keymat, nil
}

func (s *Session) computeIKEAuthData(initiator bool, idPayloadBody []byte) ([]byte, error) {
	if len(idPayloadBody) == 0 {
		return nil, errors.New("IKE_AUTH ID payload unavailable")
	}
	prf, msk, keys, msg, nonce, err := s.ikeAuthInputs(initiator)
	if err != nil {
		return nil, err
	}
	keyPad := prf.Compute(msk, []byte("Key Pad for IKEv2"))
	defer enginecrypto.Wipe(keyPad)
	authKey := keys.SKPi
	if !initiator {
		authKey = keys.SKPr
	}
	if len(authKey) == 0 {
		return nil, errors.New("IKE_AUTH SK_p unavailable")
	}
	macedID := prf.Compute(authKey, idPayloadBody)
	defer enginecrypto.Wipe(macedID)
	signedOctets := make([]byte, 0, len(msg)+len(nonce)+len(macedID))
	signedOctets = append(signedOctets, msg...)
	signedOctets = append(signedOctets, nonce...)
	signedOctets = append(signedOctets, macedID...)
	defer enginecrypto.Wipe(signedOctets)
	return prf.Compute(keyPad, signedOctets), nil
}

func (s *Session) ikeAuthInputs(initiator bool) (enginecrypto.PRF, []byte, *ikev2.IKESAKeys, []byte, []byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.prf == nil {
		return nil, nil, nil, nil, nil, errors.New("IKE PRF unavailable")
	}
	msk := clone(s.eapKeys.MSK)
	if !s.eapKeySet || len(msk) == 0 {
		return nil, nil, nil, nil, nil, errors.New("EAP MSK unavailable")
	}
	keys := cloneIKESAKeys(s.keys)
	if keys == nil {
		return nil, nil, nil, nil, nil, errors.New("IKE SA keys unavailable")
	}
	msg := clone(s.msgBuffer)
	nonce := clone(s.nr)
	if !initiator {
		msg = clone(s.respMsgBuffer)
		nonce = clone(s.ni)
	}
	if len(msg) == 0 {
		return nil, nil, nil, nil, nil, errors.New("IKE_AUTH signed message buffer unavailable")
	}
	if len(nonce) == 0 {
		return nil, nil, nil, nil, nil, errors.New("IKE_AUTH nonce unavailable")
	}
	return s.prf, msk, keys, msg, nonce, nil
}

func (s *Session) currentIKEIdentity() string {
	if s == nil || s.cfg == nil {
		return ""
	}
	s.mu.RLock()
	eapIdentity := strings.TrimSpace(s.eapIdentity)
	s.mu.RUnlock()
	if eapIdentity != "" {
		return eapIdentity
	}
	if fastID := strings.TrimSpace(s.cfg.FastReauthID); fastID != "" {
		return fastID
	}
	return s.currentEAPIdentity()
}

func encodeIDPayloadBody(idType byte, data []byte) []byte {
	out := make([]byte, 4+len(data))
	out[0] = idType
	copy(out[4:], data)
	return out
}

type decryptedEncryptedPacket struct {
	Packet         *ikev2.IKEPacket
	FirstPayload   byte
	Plaintext      []byte
	FragmentNumber uint16
	FragmentTotal  uint16
}

func (s *Session) buildEncryptedPacket(exchangeType byte, messageID uint32, payloads []ikev2.Payload) ([]byte, error) {
	return s.buildEncryptedPayloadPacket(exchangeType, messageID, ikev2.PayloadSK, 0, 0, true, ikev2.FlagInitiator, payloads)
}

func (s *Session) buildEncryptedResponsePacket(exchangeType byte, messageID uint32, payloads []ikev2.Payload) ([]byte, error) {
	return s.buildEncryptedPayloadPacket(exchangeType, messageID, ikev2.PayloadSK, 0, 0, false, ikev2.FlagResponse, payloads)
}

func (s *Session) buildSKFPacket(exchangeType byte, messageID uint32, fragmentNumber, fragmentTotal uint16, payloads []ikev2.Payload) ([]byte, error) {
	if fragmentNumber == 0 || fragmentTotal == 0 || fragmentNumber > fragmentTotal {
		return nil, errors.New("invalid IKE SKF fragment numbers")
	}
	return s.buildEncryptedPayloadPacket(exchangeType, messageID, ikev2.PayloadSKF, fragmentNumber, fragmentTotal, true, ikev2.FlagInitiator, payloads)
}

func (s *Session) buildEncryptedPayloadPacket(exchangeType byte, messageID uint32, outerPayload byte, fragmentNumber, fragmentTotal uint16, initiator bool, flags byte, payloads []ikev2.Payload) ([]byte, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	firstPayload := firstPayloadType(payloads)
	emptyInformational := exchangeType == ikev2.ExchangeINFORMATIONAL && len(payloads) == 0
	if firstPayload == ikev2.PayloadNone && !emptyInformational {
		return nil, errors.New("encrypted IKE packet has no inner payload")
	}
	var plain []byte
	if !emptyInformational {
		var err error
		plain, err = ikev2.EncodePayloadChain(payloads)
		if err != nil {
			return nil, err
		}
	}
	s.mu.RLock()
	spii, spir := s.spii, s.spir
	keys := cloneIKESAKeys(s.keys)
	s.mu.RUnlock()
	encrypted, err := encryptIKEPlaintext(keys, initiator, plain)
	if err != nil {
		return nil, err
	}

	payloadLen := 4 + len(encrypted)
	if outerPayload == ikev2.PayloadSKF {
		payloadLen += 4
	}
	header := &ikev2.IKEHeader{
		SPIi:         spii,
		SPIr:         spir,
		NextPayload:  outerPayload,
		Version:      ikev2.VersionIKEv2,
		ExchangeType: exchangeType,
		Flags:        flags,
		MessageID:    messageID,
		Length:       uint32(28 + payloadLen + ikeICVLength(keys, initiator)),
	}
	out := header.Encode()
	payloadNext := firstPayload
	if outerPayload == ikev2.PayloadSKF && fragmentNumber != 1 {
		payloadNext = ikev2.PayloadNone
	}
	out = append(out, payloadNext, 0, 0, 0)
	binary.BigEndian.PutUint16(out[len(out)-2:], uint16(payloadLen+ikeICVLength(keys, initiator)))
	if outerPayload == ikev2.PayloadSKF {
		var frag [4]byte
		binary.BigEndian.PutUint16(frag[0:2], fragmentNumber)
		binary.BigEndian.PutUint16(frag[2:4], fragmentTotal)
		out = append(out, frag[:]...)
	}
	out = append(out, encrypted...)
	out = append(out, ikeIntegritySum(keys, initiator, out)...)
	return out, nil
}

func (s *Session) decryptEncryptedPacket(data []byte) (*decryptedEncryptedPacket, error) {
	return s.decryptEncryptedPacketFrom(data, false)
}

func (s *Session) decryptEncryptedPacketFrom(data []byte, initiator bool) (*decryptedEncryptedPacket, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	header, err := ikev2.DecodeHeader(data)
	if err != nil {
		return nil, err
	}
	if header.NextPayload != ikev2.PayloadSK && header.NextPayload != ikev2.PayloadSKF {
		return nil, errors.New("IKE packet does not contain SK/SKF payload")
	}
	limit := int(header.Length)
	if limit == 0 {
		limit = len(data)
	}
	if limit > len(data) {
		return nil, ikev2.ErrPayloadLength
	}
	if limit < 32 {
		return nil, ikev2.ErrPayloadTooShort
	}
	payloadHeader, err := ikev2.DecodePayloadHeader(data[28:32])
	if err != nil {
		return nil, err
	}
	payloadLen := int(payloadHeader.Length)
	if payloadLen < 4 || 28+payloadLen > limit {
		return nil, ikev2.ErrPayloadLength
	}
	firstPayload := payloadHeader.NextPayload
	bodyOff := 32
	var fragmentNumber, fragmentTotal uint16
	if header.NextPayload == ikev2.PayloadSKF {
		if payloadLen < 8 || limit < 36 {
			return nil, ikev2.ErrPayloadTooShort
		}
		fragmentNumber = binary.BigEndian.Uint16(data[32:34])
		fragmentTotal = binary.BigEndian.Uint16(data[34:36])
		bodyOff = 36
	}

	s.mu.RLock()
	keys := cloneIKESAKeys(s.keys)
	s.mu.RUnlock()
	icvLen := ikeICVLength(keys, initiator)
	if icvLen > 0 {
		if limit-bodyOff < icvLen {
			return nil, errors.New("IKE encrypted payload shorter than ICV")
		}
		want := ikeIntegritySum(keys, initiator, data[:limit-icvLen])
		if !hmac.Equal(data[limit-icvLen:limit], want) {
			return nil, errors.New("IKE integrity check failed")
		}
	}
	encryptedEnd := limit - icvLen
	plain, err := decryptIKECiphertext(keys, initiator, data[bodyOff:encryptedEnd])
	if err != nil {
		return nil, err
	}
	var payloads []ikev2.Payload
	if header.NextPayload != ikev2.PayloadSKF || fragmentTotal <= 1 {
		payloads, err = ikev2.DecodePayloadChain(firstPayload, plain)
		if err != nil {
			return nil, err
		}
	}
	return &decryptedEncryptedPacket{
		Packet: &ikev2.IKEPacket{
			Header: &ikev2.IKEHeader{
				SPIi:         header.SPIi,
				SPIr:         header.SPIr,
				NextPayload:  firstPayload,
				Version:      header.Version,
				ExchangeType: header.ExchangeType,
				Flags:        header.Flags,
				MessageID:    header.MessageID,
				Length:       header.Length,
			},
			Payloads: payloads,
		},
		FirstPayload:   firstPayload,
		Plaintext:      plain,
		FragmentNumber: fragmentNumber,
		FragmentTotal:  fragmentTotal,
	}, nil
}

func (s *Session) decryptAndParse(data []byte) (*ikev2.IKEPacket, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	header, err := ikev2.DecodeHeader(data)
	if err != nil {
		return nil, err
	}
	if header.NextPayload == ikev2.PayloadSK || header.NextPayload == ikev2.PayloadSKF {
		decoded, err := s.decryptEncryptedPacket(data)
		if err != nil {
			return nil, err
		}
		if header.NextPayload == ikev2.PayloadSKF {
			return s.handleDecryptedSKF(header, decoded)
		}
		return decoded.Packet, nil
	}
	return ikev2.DecodePacket(data)
}

func (s *Session) handleDecryptedSKF(header *ikev2.IKEHeader, decoded *decryptedEncryptedPacket) (*ikev2.IKEPacket, error) {
	if decoded == nil {
		return nil, errors.New("nil decrypted SKF packet")
	}
	if decoded.FragmentNumber == 0 || decoded.FragmentTotal == 0 || decoded.FragmentNumber > decoded.FragmentTotal {
		return nil, errors.New("invalid IKE SKF fragment numbers")
	}
	s.mu.Lock()
	if s.fragments == nil {
		s.fragments = newFragmentBuffer()
	}
	fragments := s.fragments
	s.mu.Unlock()
	complete, err := fragments.addFragment(header.MessageID, decoded.FragmentNumber, decoded.FragmentTotal, decoded.FirstPayload, decoded.Plaintext)
	if err != nil {
		return nil, err
	}
	if !complete {
		return nil, nil
	}
	firstPayload, plain, err := fragments.reassemble(header.MessageID)
	if err != nil {
		return nil, err
	}
	payloads, err := ikev2.DecodePayloadChain(firstPayload, plain)
	if err != nil {
		return nil, err
	}
	return &ikev2.IKEPacket{
		Header: &ikev2.IKEHeader{
			SPIi:         header.SPIi,
			SPIr:         header.SPIr,
			NextPayload:  firstPayload,
			Version:      header.Version,
			ExchangeType: header.ExchangeType,
			Flags:        header.Flags,
			MessageID:    header.MessageID,
			Length:       header.Length,
		},
		Payloads: payloads,
	}, nil
}

type fragmentBuffer struct {
	mu   sync.Mutex
	sets map[uint32]*fragmentSet
}

// ikeFragmentCollector accumulates RAW (still-encrypted) SKF datagrams per IKE
// message ID until a fragmented response is complete, without decrypting. The
// resident dispatcher reads the fragment number/total from the clear SKF payload
// header (bytes [32:36]) and uses this so it can deliver one complete reply per
// message ID through the TaskManager — which otherwise delivers exactly once.
// Non-fragmented responses bypass it (delivered immediately).
type ikeFragmentCollector struct {
	mu   sync.Mutex
	sets map[uint32]*ikeFragmentSet
}

type ikeFragmentSet struct {
	total uint16
	parts map[uint16][]byte
}

func newIKEFragmentCollector() *ikeFragmentCollector {
	return &ikeFragmentCollector{sets: make(map[uint32]*ikeFragmentSet)}
}

// addRecord stores a raw datagram belonging to messageID with the given fragment
// number/total. When all fragments 1..total are present it returns the complete,
// ordered slice of raw datagrams and clears the entry; otherwise (nil, false).
func (c *ikeFragmentCollector) addRecord(messageID uint32, number, total uint16, data []byte) ([][]byte, bool) {
	if number == 0 || total <= 1 {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	set := c.sets[messageID]
	if set == nil {
		set = &ikeFragmentSet{total: total, parts: make(map[uint16][]byte)}
		c.sets[messageID] = set
	}
	if total != set.total {
		// Peer changed the total mid-stream; restart with the latest view.
		set.total = total
		set.parts = map[uint16][]byte{number: clone(data)}
		return nil, false
	}
	if _, exists := set.parts[number]; !exists {
		set.parts[number] = clone(data)
	}
	if len(set.parts) != int(set.total) {
		return nil, false
	}
	out := make([][]byte, 0, set.total)
	for i := uint16(1); i <= set.total; i++ {
		out = append(out, set.parts[i])
	}
	delete(c.sets, messageID)
	return out, true
}

// drop removes any partial accumulation for messageID (e.g. on reauth reset).
func (c *ikeFragmentCollector) drop(messageID uint32) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.sets, messageID)
	c.mu.Unlock()
}

func (c *ikeFragmentCollector) reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.sets = make(map[uint32]*ikeFragmentSet)
	c.mu.Unlock()
}

type fragmentSet struct {
	total    uint16
	parts    map[uint16][]byte
	size     int
	first    byte
	complete bool
}

func newFragmentBuffer() *fragmentBuffer {
	return &fragmentBuffer{sets: make(map[uint32]*fragmentSet)}
}

func (b *fragmentBuffer) addFragment(messageID uint32, number, total uint16, firstPayload byte, data []byte) (bool, error) {
	if b == nil {
		return false, errors.New("nil IKE fragment buffer")
	}
	if number == 0 || total == 0 || number > total {
		return false, errors.New("invalid IKE SKF fragment numbers")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sets == nil {
		b.sets = make(map[uint32]*fragmentSet)
	}
	set := b.sets[messageID]
	if set == nil {
		set = &fragmentSet{total: total, parts: make(map[uint16][]byte)}
		b.sets[messageID] = set
	}
	if total > set.total {
		set.total = total
		set.parts = make(map[uint16][]byte)
		set.size = 0
		set.complete = false
	} else if total != set.total {
		return false, fmt.Errorf("inconsistent IKE fragment total: have %d got %d", set.total, total)
	}
	if _, exists := set.parts[number]; exists {
		return false, nil
	}
	if number == 1 {
		set.first = firstPayload
	}
	nextSize := set.size + len(data)
	if nextSize > 64*1024 {
		delete(b.sets, messageID)
		return false, fmt.Errorf("IKE fragment payload too large: %d > %d", nextSize, 64*1024)
	}
	set.parts[number] = clone(data)
	set.size = nextSize
	set.complete = len(set.parts) == int(set.total)
	return set.complete, nil
}

func (b *fragmentBuffer) reassemble(messageID uint32) (byte, []byte, error) {
	if b == nil {
		return 0, nil, errors.New("nil IKE fragment buffer")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	set := b.sets[messageID]
	if set == nil {
		return 0, nil, errors.New("IKE fragment set missing")
	}
	if set.first == ikev2.PayloadNone {
		return 0, nil, errors.New("IKE first fragment payload type unavailable")
	}
	out := make([]byte, 0, set.size)
	for i := uint16(1); i <= set.total; i++ {
		part, ok := set.parts[i]
		if !ok {
			return 0, nil, fmt.Errorf("missing IKE fragment %d/%d", i, set.total)
		}
		out = append(out, part...)
	}
	delete(b.sets, messageID)
	return set.first, out, nil
}

func extractEAPPayload(packet *ikev2.IKEPacket) (*eap.EAPPacket, error) {
	if packet == nil {
		return nil, nil
	}
	for _, payload := range packet.Payloads {
		eapPayload, ok := payload.(*ikev2.EncryptedPayloadEAP)
		if !ok {
			continue
		}
		return eap.Parse(eapPayload.Data)
	}
	return nil, nil
}

func cloneIDPayload(p *ikev2.EncryptedPayloadID) *ikev2.EncryptedPayloadID {
	if p == nil {
		return nil
	}
	return &ikev2.EncryptedPayloadID{
		PayloadType: p.PayloadType,
		IDType:      p.IDType,
		Data:        clone(p.Data),
	}
}

func (s *Session) rememberResponderIDr(idr *ikev2.EncryptedPayloadID) {
	if s == nil || idr == nil || idr.PayloadType != ikev2.PayloadIDr {
		return
	}
	s.mu.Lock()
	s.responderIDr = cloneIDPayload(idr)
	s.mu.Unlock()
}

func (s *Session) rememberResponderIDrFromPacket(packet *ikev2.IKEPacket) {
	if s == nil || packet == nil {
		return
	}
	for _, payload := range packet.Payloads {
		if idr, ok := payload.(*ikev2.EncryptedPayloadID); ok && idr.PayloadType == ikev2.PayloadIDr {
			s.rememberResponderIDr(idr)
			return
		}
	}
}

func (s *Session) cachedResponderIDr() *ikev2.EncryptedPayloadID {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneIDPayload(s.responderIDr)
}

func (s *Session) handleIKEAuthEAPResponse(data []byte) ([]byte, error) {
	packet, err := s.decryptAndParse(data)
	if err != nil {
		return nil, err
	}
	return s.handleParsedIKEAuthEAPPacket(packet)
}

// handleParsedIKEAuthEAPPacket produces the next encrypted IKE_AUTH packet in
// response to a peer EAP request (or, on EAP-Success, the final AUTH packet). It
// is the packet-building view used by direct unit tests; the live handshake uses
// buildIKEAuthEAPPayloads + sendEncryptedWithRetry so the response is
// retransmitted and serialized through the TaskManager.
func (s *Session) handleParsedIKEAuthEAPPacket(packet *ikev2.IKEPacket) ([]byte, error) {
	payloads, err := s.buildIKEAuthEAPPayloads(packet)
	if err != nil {
		return nil, err
	}
	return s.buildEncryptedPacket(ikev2.ExchangeIKE_AUTH, packet.Header.MessageID+1, payloads)
}

// buildIKEAuthEAPPayloads returns the inner payloads for the next IKE_AUTH
// request given a peer EAP request: an EAP-Response, or — on EAP-Success — the
// final AUTH payload. Single source of truth for EAP-round advancement.
func (s *Session) buildIKEAuthEAPPayloads(packet *ikev2.IKEPacket) ([]ikev2.Payload, error) {
	if packet == nil || packet.Header == nil || packet.Header.ExchangeType != ikev2.ExchangeIKE_AUTH {
		return nil, errors.New("unexpected IKE_AUTH EAP packet")
	}
	s.rememberResponderIDrFromPacket(packet)
	eapPacket, err := extractEAPPayload(packet)
	if err != nil {
		return nil, err
	}
	if eapPacket == nil {
		// The responder sent an IKE_AUTH reply with neither AUTH nor EAP — i.e. it
		// rejected the request (typically a Notify error). Log the decrypted
		// payload/notify types so the reject cause is visible in smoke logs.
		if s.logger != nil {
			s.logger.Warn("IKE_AUTH response had no EAP payload; responder rejected the request before EAP",
				zap.Strings("payloads", summarizeIKEAuthResponsePayloads(packet)))
		}
		return nil, errors.New("IKE_AUTH response missing EAP payload")
	}
	if eapPacket.Code == eap.CodeSuccess {
		s.logEAPSuccess()
		return s.buildIKEAuthFinalPayloads()
	}
	if eapPacket.Code == eap.CodeFailure {
		if s.logger != nil {
			s.logger.Warn("收到 EAP Failure",
				s.swuLogFields(zap.Uint8("eap_identifier", eapPacket.Identifier))...,
			)
		}
		return nil, errors.New("IKE_AUTH EAP authentication failed")
	}
	if eapPacket.Code != eap.CodeRequest {
		return nil, fmt.Errorf("unexpected EAP code %d", eapPacket.Code)
	}
	response, err := s.handleEAPPacket(eapPacket)
	if err != nil {
		return nil, err
	}
	return []ikev2.Payload{&ikev2.EncryptedPayloadEAP{Data: response}}, nil
}

func hasPayloadType(packet *ikev2.IKEPacket, payloadType byte) bool {
	if packet == nil {
		return false
	}
	for _, payload := range packet.Payloads {
		if payload != nil && payload.Type() == payloadType {
			return true
		}
	}
	return false
}

// summarizeIKEAuthResponsePayloads returns a human-readable summary of the
// payload types (and, for notifies, the notify message type) in an IKE_AUTH
// response. Used to log the responder's reject reason when the response carries
// neither AUTH nor EAP.
func summarizeIKEAuthResponsePayloads(packet *ikev2.IKEPacket) []string {
	if packet == nil {
		return nil
	}
	var out []string
	for _, p := range packet.Payloads {
		if p == nil {
			continue
		}
		if n, ok := p.(*ikev2.EncryptedPayloadNotify); ok {
			out = append(out, fmt.Sprintf("notify/%d", n.NotifyType))
			continue
		}
		out = append(out, fmt.Sprintf("payload/%d", p.Type()))
	}
	return out
}

func (s *Session) handleEAP(data []byte) ([]byte, error) {
	packet, err := eap.Parse(data)
	if err != nil {
		return nil, err
	}
	return s.handleEAPPacket(packet)
}

func (s *Session) handleEAPPacket(packet *eap.EAPPacket) ([]byte, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	if packet == nil {
		return nil, errors.New("nil EAP packet")
	}
	if packet.Code == eap.CodeSuccess || packet.Code == eap.CodeFailure {
		return packet.Encode(), nil
	}
	if packet.Code != eap.CodeRequest {
		return nil, fmt.Errorf("unexpected EAP code %d", packet.Code)
	}
	if packet.Type != eap.TypeAKA {
		return nil, fmt.Errorf("unsupported EAP method %d", packet.Type)
	}
	switch packet.Subtype {
	case eap.SubtypeAKAIdentity:
		return s.handleEAPAKAIdentity(packet)
	case eap.SubtypeAKAChallenge:
		return s.handleEAPAKAChallenge(packet)
	case eap.SubtypeAKANotification:
		return s.handleEAPAKANotification(packet)
	default:
		return nil, fmt.Errorf("unsupported EAP-AKA subtype %d", packet.Subtype)
	}
}

func (s *Session) handleEAPAKAIdentity(packet *eap.EAPPacket) ([]byte, error) {
	identity := s.currentEAPIdentity()
	if identity == "" {
		return nil, errors.New("EAP identity unavailable")
	}
	attrs := eap.AppendAttributes(eap.ATIdentity(identity))
	response := (&eap.EAPPacket{
		Code:       eap.CodeResponse,
		Identifier: packet.Identifier,
		Type:       eap.TypeAKA,
		Subtype:    eap.SubtypeAKAIdentity,
		Data:       attrs,
	}).Encode()
	s.rememberAKAIdentityExchange(packet.Encode(), response)
	return response, nil
}

func (s *Session) handleEAPAKAChallenge(packet *eap.EAPPacket) ([]byte, error) {
	attrs, err := eap.ParseAttributes(packet.Data)
	if err != nil {
		return nil, err
	}
	s.logEAPAKAChallenge(packet.Identifier, attrs)
	randBytes, err := akaAttribute16(attrs, eap.AttrRAND)
	if err != nil {
		return nil, err
	}
	autnBytes, err := akaAttribute16(attrs, eap.AttrAUTN)
	if err != nil {
		return nil, err
	}
	provider := s.currentAKAProvider()
	if provider == nil {
		return nil, errors.New("AKA provider unavailable")
	}
	akaStartedAt := time.Now()
	akaResult, akaErr := provider.CalculateAKA(randBytes, autnBytes)
	akaElapsed := time.Since(akaStartedAt)
	// Some legacy providers returned AUTS with a nil error.  Accept that shape as
	// a synchronization failure too, while the host adapters now consistently
	// return sim.ErrSyncFailure.
	if len(akaResult.AUTS) > 0 && (errors.Is(akaErr, sim.ErrSyncFailure) ||
		(len(akaResult.RES) == 0 && len(akaResult.CK) == 0 && len(akaResult.IK) == 0)) {
		if s.logger != nil {
			s.logger.Warn("EAP-AKA SIM 序列号不同步，发送 AT_AUTS",
				s.swuLogFields(
					zap.Uint8("eap_identifier", packet.Identifier),
					zap.Int("auts_len", len(akaResult.AUTS)),
					zap.Int64("sim_aka_elapsed_ms", akaElapsed.Milliseconds()),
				)...,
			)
		}
		return eap.BuildSyncFailureResponse(eap.TypeAKA, packet.Identifier, akaResult.AUTS), nil
	}
	if akaErr != nil {
		return nil, akaErr
	}
	if len(akaResult.RES) == 0 || len(akaResult.CK) == 0 || len(akaResult.IK) == 0 {
		return nil, errors.New("AKA result incomplete")
	}
	identity := s.currentEAPIdentityForKeyDerivation()
	if identity == "" {
		return nil, errors.New("EAP key identity unavailable")
	}
	keys := eap.DeriveAKAKeys(identity, akaResult.IK, akaResult.CK)
	if _, ok := attrs[eap.AttrMAC]; !ok {
		return nil, eap.ErrATMACMissing
	}
	if err := eap.VerifyATMAC(packet.Encode(), eap.TypeAKA, keys.KAut); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.eapKeys = cloneEAPKeys(keys)
	s.eapKeySet = true
	s.eapIdentity = identity
	s.mu.Unlock()

	responseAttrs := eap.AppendAttributes(eap.ATRES(akaResult.RES), eap.ATMACPlaceholder())
	responseAttrs, responseHasCheckcode, responseHasResultInd := s.appendAKAChallengeMetaAttrs(responseAttrs, attrs)
	response, err := eap.BuildSignedEAPResponse(eap.TypeAKA, packet.Identifier, eap.SubtypeAKAChallenge, responseAttrs, keys.KAut)
	if err != nil {
		return nil, err
	}
	// Catch an internal response-layout regression before putting an invalid RES
	// response on the wire.  This mirrors the binary's MAC self-check path.
	if err := eap.VerifyATMAC(response, eap.TypeAKA, keys.KAut); err != nil {
		return nil, fmt.Errorf("self-check EAP-AKA response: %w", err)
	}
	if s.logger != nil {
		s.logger.Info("EAP-AKA Challenge 响应已生成",
			s.swuLogFields(
				zap.Uint8("eap_identifier", packet.Identifier),
				zap.Int("res_len", len(akaResult.RES)),
				zap.Int64("sim_aka_elapsed_ms", akaElapsed.Milliseconds()),
				zap.String("aka_challenge_mode", s.configuredAKAChallengeMode()),
				zap.Bool("response_has_at_checkcode", responseHasCheckcode),
				zap.Bool("response_has_at_result_ind", responseHasResultInd),
			)...,
		)
	}
	return response, nil
}

const (
	akaChallengeModeMinimal   = "minimal"
	akaChallengeModeCheckcode = "checkcode"
	akaChallengeModeRecompute = "recompute"
	akaChallengeModeOmit      = "omit"
)

// normalizeAKAChallengeMode preserves the aliases accepted by the reference
// implementation.  Empty configuration intentionally means "minimal": only
// answer AT_CHECKCODE when the peer supplied a non-empty value.
func normalizeAKAChallengeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "minimal":
		return akaChallengeModeMinimal
	case "echo", "checkcode":
		return akaChallengeModeCheckcode
	case "recalc", "recompute":
		return akaChallengeModeRecompute
	case "off", "none", "omit", "no_check", "no_checkcode":
		return akaChallengeModeOmit
	default:
		return strings.ToLower(strings.TrimSpace(mode))
	}
}

func (s *Session) appendAKAChallengeMetaAttrs(response []byte, challenge map[byte]*eap.Attribute) ([]byte, bool, bool) {
	mode := s.configuredAKAChallengeMode()
	checkcodeAttr, hasCheckcode := challenge[eap.AttrCheckcode]
	hasCheckcodeValue := hasCheckcode && checkcodeAttr != nil && len(checkcodeAttr.Value) > 2
	metaEnabled := mode == akaChallengeModeCheckcode || mode == akaChallengeModeRecompute ||
		(mode == akaChallengeModeMinimal && hasCheckcodeValue)
	if !metaEnabled {
		return response, false, false
	}
	resultInd := false
	if _, ok := challenge[eap.AttrResultInd]; ok {
		response = append(response, eap.ATResultInd().Encode()...)
		resultInd = true
	}

	var checkcode []byte
	switch mode {
	case akaChallengeModeMinimal:
		// The binary's minimal path only engages when the peer supplied an actual
		// checkcode after the two reserved bytes.
		if hasCheckcodeValue {
			checkcode = s.calculateAKACheckcode()
		}
	case akaChallengeModeCheckcode:
		// "checkcode" (and its "echo" alias) preserves the peer value byte for
		// byte, including the two reserved bytes.
		if hasCheckcodeValue {
			response = append(response, eap.NewAttribute(eap.AttrCheckcode, checkcodeAttr.Value).Encode()...)
			return response, true, resultInd
		}
	case akaChallengeModeRecompute:
		if hasCheckcode {
			checkcode = s.calculateAKACheckcode()
		}
	default:
		// Unknown values are deliberately conservative and add no checkcode.
	}
	if len(checkcode) > 0 {
		response = append(response, eap.ATCheckcode(checkcode).Encode()...)
		return response, true, resultInd
	}
	return response, false, resultInd
}

func (s *Session) configuredAKAChallengeMode() string {
	if s == nil || s.cfg == nil {
		return akaChallengeModeMinimal
	}
	return normalizeAKAChallengeMode(s.cfg.AKAChallengeMode)
}

func (s *Session) rememberAKAIdentityExchange(request, response []byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.akaIdentityTranscript = append(s.akaIdentityTranscript, clone(request), clone(response))
	s.mu.Unlock()
}

func (s *Session) calculateAKACheckcode() []byte {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	transcript := make([][]byte, len(s.akaIdentityTranscript))
	for i := range s.akaIdentityTranscript {
		transcript[i] = clone(s.akaIdentityTranscript[i])
	}
	s.mu.RUnlock()
	h := sha1.New()
	for _, packet := range transcript {
		_, _ = h.Write(packet)
	}
	return h.Sum(nil)
}

func (s *Session) handleEAPAKANotification(packet *eap.EAPPacket) ([]byte, error) {
	attrs, err := eap.ParseAttributes(packet.Data)
	if err != nil {
		return nil, err
	}
	notification := attrs[eap.AttrNotification]
	if notification == nil || len(notification.Value) < 2 {
		return nil, errors.New("EAP-AKA AT_NOTIFICATION missing or short")
	}
	code := binary.BigEndian.Uint16(notification.Value[:2])
	if macAttr := attrs[eap.AttrMAC]; macAttr != nil {
		s.mu.RLock()
		keys := cloneEAPKeys(s.eapKeys)
		keySet := s.eapKeySet
		s.mu.RUnlock()
		if !keySet {
			return nil, errors.New("EAP-AKA notification received before key establishment")
		}
		if err := eap.VerifyATMAC(packet.Encode(), eap.TypeAKA, keys.KAut); err != nil {
			return nil, err
		}
	}
	if s.logger != nil {
		s.logger.Info("收到 EAP-AKA Notification",
			s.swuLogFields(
				zap.Uint8("eap_identifier", packet.Identifier),
				zap.Uint16("notification_code", code),
				zap.String("meaning", eap.NotificationCodeToString(code)),
			)...,
		)
	}
	// The reference client acknowledges AKA/Notification with an empty subtype
	// payload; the following EAP-Success/EAP-Failure carries the final result.
	return (&eap.EAPPacket{
		Code:       eap.CodeResponse,
		Identifier: packet.Identifier,
		Type:       eap.TypeAKA,
		Subtype:    eap.SubtypeAKANotification,
	}).Encode(), nil
}

func (s *Session) currentAKAProvider() sim.AKAProvider {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.akaProvider
}

func (s *Session) currentEAPIdentity() string {
	if s == nil || s.cfg == nil {
		return ""
	}
	s.mu.RLock()
	eapIdentity := strings.TrimSpace(s.eapIdentity)
	s.mu.RUnlock()
	if eapIdentity != "" {
		return eapIdentity
	}
	if fastID := strings.TrimSpace(s.cfg.FastReauthID); fastID != "" {
		return fastID
	}
	if identity := strings.TrimSpace(s.cfg.Identity); identity != "" {
		return identity
	}
	return buildNAI(s.cfg.IMSI, s.cfg.MCC, s.cfg.MNC)
}

func (s *Session) currentEAPIdentityForKeyDerivation() string {
	return s.currentEAPIdentity()
}

func buildNAI(imsi, mcc, mnc string) string {
	imsi = strings.TrimSpace(imsi)
	if imsi == "" {
		return ""
	}
	mcc = onlyDigitsString(mcc)
	mnc = onlyDigitsString(mnc)
	if mcc == "" && len(imsi) >= 3 {
		mcc = imsi[:3]
	}
	if mnc == "" && len(imsi) >= 5 {
		mnc = imsi[3:5]
	}
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	if mcc == "" || mnc == "" {
		return ""
	}
	return fmt.Sprintf("0%s@nai.epc.mnc%s.mcc%s.3gppnetwork.org", imsi, numericWidth(mnc, 3), numericWidth(mcc, 3))
}

func onlyDigitsString(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func numericWidth(s string, width int) string {
	s = onlyDigitsString(s)
	if len(s) >= width {
		return s
	}
	return strings.Repeat("0", width-len(s)) + s
}

func akaAttribute16(attrs map[byte]*eap.Attribute, attrType byte) ([]byte, error) {
	attr := attrs[attrType]
	if attr == nil {
		return nil, fmt.Errorf("EAP-AKA attribute %d missing", attrType)
	}
	if len(attr.Value) < 18 {
		return nil, fmt.Errorf("EAP-AKA attribute %d too short", attrType)
	}
	return clone(attr.Value[2:18]), nil
}

func (s *Session) UpdateAddresses(oldIP, newIP string) error {
	if s == nil {
		return ErrNotImplemented
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return context.Canceled
	}
	s.oldIP = oldIP
	s.newIP = newIP
	return nil
}

type createChildSARekeyRequest struct {
	Packet       []byte
	MessageID    uint32
	ChildSPIi    uint32
	OldChildSPIr uint32
	Nonce        []byte
	DH           *enginecrypto.DiffieHellman
}

type createChildSARejectError struct {
	NotifyType uint16
}

func (e *createChildSARejectError) Error() string {
	if e == nil {
		return "CREATE_CHILD_SA rejected"
	}
	return "CREATE_CHILD_SA rejected: " + ikev2.NotifyTypeToString(e.NotifyType)
}

func (s *Session) RekeyChildSA(ctxs ...context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	ctx := optionalContext(ctxs...)
	if err := ctx.Err(); err != nil {
		return err
	}
	s.rekeyMu.Lock()
	defer s.rekeyMu.Unlock()
	if !s.lastRekeyTime.IsZero() && time.Since(s.lastRekeyTime) < 30*time.Second {
		return nil
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	req, err := s.buildCreateChildSARekeyPacket()
	if err != nil {
		return err
	}
	// Enqueue the pre-built request (its message ID was assigned by the builder)
	// and wait for the dispatcher-routed response. The TaskManager retransmits
	// on loss (G1) and serializes against concurrent DPD/IKE-SA rekey (G3).
	reply, err := s.awaitReply(ctx, req.MessageID, [][]byte{req.Packet})
	if err != nil {
		return err
	}
	if err := s.handleCreateChildSAResp(reply[0], req); err != nil {
		return err
	}
	if req.OldChildSPIr != 0 {
		_ = s.SendDeleteChildSA(ctx, req.OldChildSPIr)
	}
	return nil
}

func (s *Session) buildCreateChildSARekeyPacket() (*createChildSARekeyRequest, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	s.mu.RLock()
	oldOut := s.childSAOut
	oldSPIi := s.childSPIi
	oldSPIr := s.childSPIr
	selectorsI := cloneTrafficSelectors(s.tsi)
	selectorsR := cloneTrafficSelectors(s.tsr)
	s.mu.RUnlock()
	if oldOut == nil || oldSPIr == 0 {
		return nil, errors.New("Child SA unavailable for rekey")
	}
	var childSPIi uint32
	for attempts := 0; attempts < 8; attempts++ {
		childSPIi = randomUint32()
		if childSPIi != 0 && childSPIi != oldSPIi && childSPIi != oldOut.SPI {
			break
		}
	}
	if childSPIi == 0 || childSPIi == oldSPIi || childSPIi == oldOut.SPI {
		return nil, errors.New("generate unique Child SA initiator SPI")
	}
	nonce, err := enginecrypto.RandomBytes(32)
	if err != nil {
		return nil, fmt.Errorf("generate CREATE_CHILD_SA nonce: %w", err)
	}
	proposals := s.cfg.ESPProposals
	if len(proposals) == 0 {
		proposals = DefaultESPProposals
	}
	sa, err := buildESPProposalsWithSPI(childSPIi, proposals)
	if err != nil {
		return nil, err
	}
	if len(selectorsI) == 0 {
		selectorsI = buildTrafficSelectorsForIPStack(s.configuredIPStack())
	}
	if len(selectorsR) == 0 {
		selectorsR = cloneTrafficSelectors(selectorsI)
	}
	var oldSPI [4]byte
	binary.BigEndian.PutUint32(oldSPI[:], oldSPIr)
	payloads := []ikev2.Payload{
		sa,
		&ikev2.EncryptedPayloadNonce{Data: clone(nonce)},
		&ikev2.EncryptedPayloadNotify{ProtocolID: ikev2.ProtocolESP, NotifyType: ikev2.NotifyRekeySA, SPI: clone(oldSPI[:])},
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSi, Selectors: selectorsI},
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSr, Selectors: selectorsR},
	}
	messageID := s.nextIKEMessageID()
	packet, err := s.buildEncryptedPacket(ikev2.ExchangeCREATE_CHILD, messageID, payloads)
	if err != nil {
		return nil, err
	}
	return &createChildSARekeyRequest{
		Packet:       packet,
		MessageID:    messageID,
		ChildSPIi:    childSPIi,
		OldChildSPIr: oldSPIr,
		Nonce:        nonce,
	}, nil
}

func (s *Session) handleCreateChildSAResp(data []byte, req *createChildSARekeyRequest) error {
	if s == nil {
		return ErrNotImplemented
	}
	if req == nil {
		return errors.New("CREATE_CHILD_SA request state unavailable")
	}
	packet, err := s.decryptAndParse(data)
	if err != nil {
		return err
	}
	if packet == nil || packet.Header == nil || packet.Header.ExchangeType != ikev2.ExchangeCREATE_CHILD {
		return errors.New("unexpected CREATE_CHILD_SA response")
	}
	if packet.Header.MessageID != req.MessageID {
		return fmt.Errorf("CREATE_CHILD_SA message ID mismatch: %d != %d", packet.Header.MessageID, req.MessageID)
	}
	var sa *ikev2.EncryptedPayloadSA
	var nonce *ikev2.EncryptedPayloadNonce
	var ke *ikev2.EncryptedPayloadKE
	var tsi *ikev2.EncryptedPayloadTS
	var tsr *ikev2.EncryptedPayloadTS
	for _, payload := range packet.Payloads {
		switch p := payload.(type) {
		case *ikev2.EncryptedPayloadSA:
			sa = p
		case *ikev2.EncryptedPayloadNonce:
			nonce = p
		case *ikev2.EncryptedPayloadKE:
			ke = p
		case *ikev2.EncryptedPayloadTS:
			switch p.PayloadType {
			case ikev2.PayloadTSi:
				tsi = p
			case ikev2.PayloadTSr:
				tsr = p
			}
		case *ikev2.EncryptedPayloadNotify:
			if p.NotifyType < 16384 {
				return &createChildSARejectError{NotifyType: p.NotifyType}
			}
		}
	}
	childSPIr, ok := childResponderSPIFromSA(sa)
	if !ok {
		return errors.New("CREATE_CHILD_SA response missing responder Child SPI")
	}
	if nonce == nil || len(nonce.Data) == 0 {
		return errors.New("CREATE_CHILD_SA response missing nonce")
	}
	seed := make([]byte, 0, len(req.Nonce)+len(nonce.Data)+256)
	seed = append(seed, req.Nonce...)
	seed = append(seed, nonce.Data...)
	if ke != nil {
		if req.DH == nil {
			return errors.New("CREATE_CHILD_SA response included unexpected KE")
		}
		shared, err := req.DH.ComputeSharedSecret(ke.Data)
		if err != nil {
			return fmt.Errorf("compute CREATE_CHILD_SA DH: %w", err)
		}
		seed = append(seed, shared...)
	}
	if err := s.installChildSAsWithSeed(sa, req.ChildSPIi, childSPIr, seed); err != nil {
		return err
	}
	s.mu.Lock()
	if tsi != nil {
		s.tsi = cloneTrafficSelectors(tsi.Selectors)
	}
	if tsr != nil {
		s.tsr = cloneTrafficSelectors(tsr.Selectors)
	}
	s.lastRekeyTime = time.Now()
	s.mu.Unlock()
	return nil
}

func (s *Session) SendDeleteChildSA(ctx context.Context, spis ...uint32) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	socket, err := s.requireSocket()
	if err != nil {
		return err
	}
	deletePayload := &ikev2.EncryptedPayloadDelete{ProtocolID: ikev2.ProtocolESP}
	for _, spi := range spis {
		if spi == 0 {
			continue
		}
		deletePayload.SPIs = append(deletePayload.SPIs, uint32Bytes(spi))
	}
	if len(deletePayload.SPIs) == 0 {
		return nil
	}
	packet, err := s.buildEncryptedPacket(ikev2.ExchangeINFORMATIONAL, s.nextIKEMessageID(), []ikev2.Payload{deletePayload})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return socket.SendIKE(packet)
}

func (s *Session) StartChildSARekey(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	interval := secondsDuration(s.childSARekeyIntervalSeconds())
	if interval <= 0 {
		return nil
	}
	return s.startChildSARekey(ctx, interval)
}

func (s *Session) startChildSARekey(ctx context.Context, interval time.Duration) error {
	if s == nil {
		return ErrNotImplemented
	}
	if interval <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	timerCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		return context.Canceled
	}
	if s.childRekeyCancel != nil {
		s.mu.Unlock()
		cancel()
		return nil
	}
	s.childRekeyCancel = cancel
	s.mu.Unlock()
	go s.runChildSARekeyLoop(timerCtx, interval)
	return nil
}

func (s *Session) runChildSARekeyLoop(ctx context.Context, interval time.Duration) {
	timer := time.NewTimer(childRekeyDelay(interval))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			_ = s.RekeyChildSA(ctx)
			timer.Reset(childRekeyDelay(interval))
		}
	}
}

type ikeSARekeyRequest struct {
	Packet    []byte
	MessageID uint32
	SPIi      uint64
	SPIr      uint64
	OldSKD    []byte
	Nonce     []byte
	DH        *enginecrypto.DiffieHellman
}

type ikeSARekeyResult struct {
	SPIr  uint64
	Nonce []byte
	Keys  *ikev2.IKESAKeys
	DH    *enginecrypto.DiffieHellman
}

func (s *Session) RekeyIKESA(ctxs ...context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	ctx := optionalContext(ctxs...)
	if err := ctx.Err(); err != nil {
		return err
	}
	s.rekeyMu.Lock()
	defer s.rekeyMu.Unlock()
	if !s.lastIKERekeyTime.IsZero() && time.Since(s.lastIKERekeyTime) < 30*time.Second {
		return nil
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	req, err := s.buildIKESARekeyPacket()
	if err != nil {
		return err
	}
	// Enqueue + await: retransmission and serialization handled by TaskManager.
	reply, err := s.awaitReply(ctx, req.MessageID, [][]byte{req.Packet})
	if err != nil {
		return err
	}
	result, err := s.parseIKESARekeyResp(reply[0], req)
	if err != nil {
		return err
	}
	_ = s.SendDeleteIKESA(ctx)
	s.installRekeyedIKESA(req, result)
	return nil
}

func (s *Session) buildIKESARekeyPacket() (*ikeSARekeyRequest, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	s.mu.RLock()
	oldSPIi, oldSPIr := s.spii, s.spir
	oldSKD := []byte(nil)
	if s.keys != nil {
		oldSKD = clone(s.keys.SKD)
	}
	group := uint16(0)
	if s.dh != nil {
		group = s.dh.Group
	}
	s.mu.RUnlock()
	if oldSPIi == 0 || oldSPIr == 0 {
		return nil, errors.New("IKE SA SPIs unavailable for rekey")
	}
	if len(oldSKD) == 0 {
		return nil, errors.New("SK_d unavailable for IKE SA rekey")
	}
	if group == 0 {
		group = s.cfg.DHGroup
	}
	if group == 0 {
		group = ikev2.DH_MODP2048
	}
	nonce, err := enginecrypto.RandomBytes(32)
	if err != nil {
		return nil, fmt.Errorf("generate IKE SA rekey nonce: %w", err)
	}
	dh, err := enginecrypto.NewDiffieHellman(group)
	if err != nil {
		return nil, err
	}
	if err := dh.GenerateKey(); err != nil {
		return nil, err
	}
	newSPIi := randomUint64()
	if newSPIi == 0 || newSPIi == oldSPIi || newSPIi == oldSPIr {
		newSPIi = randomUint64()
	}
	if newSPIi == 0 || newSPIi == oldSPIi || newSPIi == oldSPIr {
		return nil, errors.New("generate unique IKE SA initiator SPI")
	}
	proposals := s.cfg.IKEProposals
	if len(proposals) == 0 {
		proposals = DefaultIKEProposals
	}
	sa, err := buildIKEProposalsWithSPI(newSPIi, proposals)
	if err != nil {
		return nil, err
	}
	payloads := []ikev2.Payload{
		sa,
		&ikev2.EncryptedPayloadNonce{Data: clone(nonce)},
		&ikev2.EncryptedPayloadKE{Group: group, Data: dh.PublicKeyBytes()},
	}
	messageID := s.nextIKEMessageID()
	packet, err := s.buildEncryptedPacket(ikev2.ExchangeCREATE_CHILD, messageID, payloads)
	if err != nil {
		return nil, err
	}
	return &ikeSARekeyRequest{
		Packet:    packet,
		MessageID: messageID,
		SPIi:      newSPIi,
		SPIr:      oldSPIr,
		OldSKD:    oldSKD,
		Nonce:     nonce,
		DH:        dh,
	}, nil
}

func (s *Session) handleRekeyIKESAResp(data []byte, req *ikeSARekeyRequest) error {
	result, err := s.parseIKESARekeyResp(data, req)
	if err != nil {
		return err
	}
	s.installRekeyedIKESA(req, result)
	return nil
}

func (s *Session) parseIKESARekeyResp(data []byte, req *ikeSARekeyRequest) (*ikeSARekeyResult, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	if req == nil {
		return nil, errors.New("IKE SA rekey request state unavailable")
	}
	packet, err := s.decryptAndParse(data)
	if err != nil {
		return nil, err
	}
	if packet == nil || packet.Header == nil || packet.Header.ExchangeType != ikev2.ExchangeCREATE_CHILD {
		return nil, errors.New("unexpected IKE SA rekey response")
	}
	if packet.Header.MessageID != req.MessageID {
		return nil, fmt.Errorf("IKE SA rekey message ID mismatch: %d != %d", packet.Header.MessageID, req.MessageID)
	}
	var sa *ikev2.EncryptedPayloadSA
	var nonce *ikev2.EncryptedPayloadNonce
	var ke *ikev2.EncryptedPayloadKE
	for _, payload := range packet.Payloads {
		switch p := payload.(type) {
		case *ikev2.EncryptedPayloadSA:
			sa = p
		case *ikev2.EncryptedPayloadNonce:
			nonce = p
		case *ikev2.EncryptedPayloadKE:
			ke = p
		case *ikev2.EncryptedPayloadNotify:
			if p.NotifyType < 16384 {
				return nil, &createChildSARejectError{NotifyType: p.NotifyType}
			}
		}
	}
	newSPIr, ok := ikeResponderSPIFromSA(sa)
	if !ok {
		return nil, errors.New("IKE SA rekey response missing responder SPI")
	}
	if nonce == nil || len(nonce.Data) == 0 {
		return nil, errors.New("IKE SA rekey response missing nonce")
	}
	if ke == nil || len(ke.Data) == 0 {
		return nil, errors.New("IKE SA rekey response missing KE")
	}
	if req.DH == nil {
		return nil, errors.New("IKE SA rekey DH state unavailable")
	}
	if req.DH.Group != 0 && ke.Group != 0 && req.DH.Group != ke.Group {
		return nil, &NegotiationError{Reason: fmt.Sprintf("invalid IKE SA rekey KE group %d", ke.Group)}
	}
	shared, err := req.DH.ComputeSharedSecret(ke.Data)
	if err != nil {
		return nil, fmt.Errorf("compute IKE SA rekey DH: %w", err)
	}
	keys, err := s.generateIKESARekeyKeys(req.OldSKD, shared, req.Nonce, nonce.Data, req.SPIi, newSPIr)
	if err != nil {
		return nil, err
	}
	return &ikeSARekeyResult{
		SPIr:  newSPIr,
		Nonce: clone(nonce.Data),
		Keys:  keys,
		DH:    req.DH,
	}, nil
}

func (s *Session) generateIKESARekeyKeys(oldSKD, shared, ni, nr []byte, spii, spir uint64) (*ikev2.IKESAKeys, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	if len(oldSKD) == 0 {
		return nil, errors.New("old SK_d unavailable")
	}
	if len(shared) == 0 {
		return nil, errors.New("IKE SA rekey shared key unavailable")
	}
	if len(ni) == 0 {
		return nil, errors.New("IKE SA rekey initiator nonce unavailable")
	}
	if len(nr) == 0 {
		return nil, errors.New("IKE SA rekey responder nonce unavailable")
	}
	s.mu.RLock()
	prf := s.prf
	prfKeyLen := 0
	if prf != nil {
		prfKeyLen = prf.KeyLen()
	}
	integKeyLen := s.integKeyLen
	encKeyLen := s.encKeyLen
	s.mu.RUnlock()
	if prf == nil {
		return nil, errors.New("IKE PRF unavailable for IKE SA rekey")
	}
	if encKeyLen <= 0 {
		return nil, errors.New("IKE encryption key length unavailable for rekey")
	}
	seed := make([]byte, 0, len(shared)+len(ni)+len(nr))
	seed = append(seed, shared...)
	seed = append(seed, ni...)
	seed = append(seed, nr...)
	skeyseed := prf.Compute(oldSKD, seed)
	defer enginecrypto.Wipe(skeyseed)

	keySeed := make([]byte, 0, len(ni)+len(nr)+16)
	keySeed = append(keySeed, ni...)
	keySeed = append(keySeed, nr...)
	var spiBytes [16]byte
	binary.BigEndian.PutUint64(spiBytes[0:8], spii)
	binary.BigEndian.PutUint64(spiBytes[8:16], spir)
	keySeed = append(keySeed, spiBytes[:]...)

	totalLen := 3*prfKeyLen + 2*integKeyLen + 2*encKeyLen
	keymat, err := enginecrypto.PrfPlus(prf, skeyseed, keySeed, totalLen)
	if err != nil {
		return nil, err
	}
	defer enginecrypto.Wipe(keymat)
	return splitIKESAKeys(keymat, prfKeyLen, integKeyLen, encKeyLen)
}

func (s *Session) installRekeyedIKESA(req *ikeSARekeyRequest, result *ikeSARekeyResult) {
	if s == nil || req == nil || result == nil {
		return
	}
	s.mu.Lock()
	oldKeys := s.keys
	s.spii = req.SPIi
	s.spir = result.SPIr
	s.keys = cloneIKESAKeys(result.Keys)
	s.dh = result.DH
	s.ni = clone(req.Nonce)
	s.nr = clone(result.Nonce)
	s.nextMessageID = 0
	s.lastIKERekeyTime = time.Now()
	s.mu.Unlock()
	wipeIKESAKeys(oldKeys)
}

func (s *Session) SendDeleteIKESA(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	socket, err := s.requireSocket()
	if err != nil {
		return err
	}
	packet, err := s.buildEncryptedPacket(ikev2.ExchangeINFORMATIONAL, s.nextIKEMessageID(), []ikev2.Payload{
		&ikev2.EncryptedPayloadDelete{ProtocolID: ikev2.ProtocolIKE},
	})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return socket.SendIKE(packet)
}

func (s *Session) StartIKESARekey(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	interval := secondsDuration(s.ikeSARekeyIntervalSeconds())
	if interval <= 0 {
		return nil
	}
	return s.startIKESARekey(ctx, interval)
}

func (s *Session) startIKESARekey(ctx context.Context, interval time.Duration) error {
	if s == nil {
		return ErrNotImplemented
	}
	if interval <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	timerCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		return context.Canceled
	}
	if s.ikeRekeyCancel != nil {
		s.mu.Unlock()
		cancel()
		return nil
	}
	s.ikeRekeyCancel = cancel
	s.mu.Unlock()
	go s.runIKESARekeyLoop(timerCtx, interval)
	return nil
}

func (s *Session) runIKESARekeyLoop(ctx context.Context, interval time.Duration) {
	timer := time.NewTimer(childRekeyDelay(interval))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			_ = s.RekeyIKESA(ctx)
			timer.Reset(childRekeyDelay(interval))
		}
	}
}

func (s *Session) Reauthenticate() {
	if s == nil {
		return
	}
	s.mu.RLock()
	ch := s.reauthTrigger
	closed := s.closed
	s.mu.RUnlock()
	if closed || ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Session) StartIKEReauth(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	return s.startIKEReauth(ctx, secondsDuration(s.reauthIntervalSeconds()))
}

func (s *Session) startIKEReauth(ctx context.Context, interval time.Duration) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	timerCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		return context.Canceled
	}
	if s.reauthTrigger == nil {
		s.reauthTrigger = make(chan struct{}, 1)
	}
	if s.reauthCancel != nil {
		s.mu.Unlock()
		cancel()
		return nil
	}
	s.reauthCancel = cancel
	s.mu.Unlock()
	go s.runIKEReauthLoop(timerCtx, interval)
	return nil
}

func (s *Session) runIKEReauthLoop(ctx context.Context, interval time.Duration) {
	var timer *time.Timer
	var timerC <-chan time.Time
	if interval > 0 {
		timer = time.NewTimer(ikeReauthDelay(interval))
		timerC = timer.C
		defer timer.Stop()
	}
	resetTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(ikeReauthDelay(interval))
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-timerC:
			_ = s.performIKEReauthentication(ctx)
			resetTimer()
		case <-s.reauthTrigger:
			_ = s.performIKEReauthentication(ctx)
			resetTimer()
		}
	}
}

func (s *Session) performIKEReauthentication(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.reauthMu.Lock()
	defer s.reauthMu.Unlock()
	s.rekeyMu.Lock()
	defer s.rekeyMu.Unlock()
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	// G4: quiesce the old SA's timers before re-handshaking (so DPD doesn't fire
	// against keys that resetForReauthentication is about to wipe), then
	// re-handshake + re-bring-up the established phase identically to the initial
	// ConnectUDP path. The IKE runtime (dispatcher + taskMgr on sessionCtx)
	// persists across reauth — only the SA crypto state is reset — so connectOnce
	// reuses the already-running transport.
	s.stopEstablishedTimers()
	_ = s.SendDeleteIKESA(ctx)
	s.resetForReauthentication()
	return s.connectOnce(ctx)
}

func (s *Session) resetForReauthentication() {
	if s == nil {
		return
	}
	s.stopDataPlane()
	s.mu.Lock()
	oldKeys := s.keys
	s.spii = randomUint64()
	s.spir = 0
	s.childSPIi = s.cfg.ChildSPIi
	s.childSPIr = 0
	s.ni = nil
	s.nr = nil
	s.dh = nil
	s.keys = nil
	s.childSAIn = nil
	s.childSAOut = nil
	s.cpConfig = ikev2.CPConfig{}
	s.tsi = nil
	s.tsr = nil
	s.msgBuffer = nil
	s.respMsgBuffer = nil
	s.responderIDr = nil
	s.eapKeys = eap.Keys{}
	s.eapKeySet = false
	s.eapIdentity = ""
	s.akaIdentityTranscript = nil
	s.established = false
	s.nextMessageID = 0
	s.lastRekeyTime = time.Time{}
	s.lastIKERekeyTime = time.Time{}
	// Drop stale IKE_SA_INIT cookie and any half-reassembled SKF set from the
	// prior SA so they cannot leak into the fresh exchange.
	s.cookie = nil
	s.sendCookie = false
	s.fragments = newFragmentBuffer()
	if s.ikeFrags != nil {
		s.ikeFrags.reset()
	}
	s.mu.Unlock()
	wipeIKESAKeys(oldKeys)
	// Drain a pending reauth signal so the fresh SA isn't immediately re-kicked.
	select {
	case <-s.reauthTrigger:
	default:
	}
}

// DPDProbe sends an empty encrypted INFORMATIONAL and waits for the peer's
// response. The TaskManager retransmits it; if the retransmission budget is
// exhausted the peer is unreachable and the session is signalled down.
func (s *Session) DPDProbe(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	reply, err := s.sendEncryptedWithRetry(ctx, ikev2.ExchangeINFORMATIONAL, nil)
	if err != nil {
		if errors.Is(err, ErrRetransmissionExhausted) {
			s.logger.Warn("DPD probe exhausted retransmissions; signalling session down")
			s.triggerSessionDown()
		}
		return err
	}
	// The DPD response is an empty INFORMATIONAL; nothing to parse. Drain any
	// late retransmissions implicitly by completing the request.
	_ = reply
	return nil
}

func (s *Session) StartDPD(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	interval := secondsDuration(s.dpdIntervalSeconds())
	if interval <= 0 {
		return nil
	}
	return s.startDPD(ctx, interval)
}

func (s *Session) startDPD(ctx context.Context, interval time.Duration) error {
	if s == nil {
		return ErrNotImplemented
	}
	if interval <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	timerCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		return context.Canceled
	}
	if s.dpdCancel != nil {
		s.mu.Unlock()
		cancel()
		return nil
	}
	s.dpdCancel = cancel
	s.mu.Unlock()
	go s.runDPDLoop(timerCtx, interval)
	return nil
}

func (s *Session) runDPDLoop(ctx context.Context, interval time.Duration) {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			_ = s.DPDProbe(ctx)
			timer.Reset(interval)
		}
	}
}

func (s *Session) SendNATKeepalive() error {
	if s == nil {
		return ErrNotImplemented
	}
	socket, err := s.requireSocket()
	if err != nil {
		return err
	}
	return socket.SendNATKeepalive()
}

func (s *Session) StartNATKeepalive(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	interval := secondsDuration(s.natKeepaliveSeconds())
	if interval <= 0 {
		return nil
	}
	return s.startNATKeepalive(ctx, interval)
}

func (s *Session) startNATKeepalive(ctx context.Context, interval time.Duration) error {
	if s == nil {
		return ErrNotImplemented
	}
	if interval <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireSocket(); err != nil {
		return err
	}
	timerCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		return context.Canceled
	}
	if s.natCancel != nil {
		s.mu.Unlock()
		cancel()
		return nil
	}
	s.natCancel = cancel
	s.mu.Unlock()
	go s.runNATKeepaliveLoop(timerCtx, interval)
	return nil
}

func (s *Session) runNATKeepaliveLoop(ctx context.Context, interval time.Duration) {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			_ = s.SendNATKeepalive()
			timer.Reset(interval)
		}
	}
}

func (s *Session) requireSocket() (*ipsec.SocketManager, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, context.Canceled
	}
	if s.socket == nil {
		return nil, errors.New("SWu socket unavailable")
	}
	return s.socket, nil
}

func (s *Session) nextIKEMessageID() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nextMessageID == 0 {
		s.nextMessageID = 1
	}
	id := s.nextMessageID
	s.nextMessageID++
	return id
}

func (s *Session) dpdIntervalSeconds() int {
	if s == nil || s.cfg == nil {
		return 0
	}
	return s.cfg.DPDIntervalSeconds
}

func (s *Session) natKeepaliveSeconds() int {
	if s == nil || s.cfg == nil {
		return 0
	}
	return s.cfg.NATKeepaliveSeconds
}

func (s *Session) childSARekeyIntervalSeconds() int {
	if s == nil || s.cfg == nil {
		return 0
	}
	if lifetime := s.authLifetimeIntervalSeconds(); lifetime > 0 {
		return int(0.8 * float64(lifetime))
	}
	return s.cfg.ChildSARekeyIntervalSeconds
}

func (s *Session) ikeSARekeyIntervalSeconds() int {
	if s == nil || s.cfg == nil {
		return 0
	}
	if lifetime := s.authLifetimeIntervalSeconds(); lifetime > 0 {
		return int(0.875 * float64(lifetime))
	}
	return s.cfg.IKESARekeyIntervalSeconds
}

func (s *Session) reauthIntervalSeconds() int {
	if s == nil || s.cfg == nil {
		return 0
	}
	if lifetime := s.authLifetimeIntervalSeconds(); lifetime > 60 {
		capSeconds := lifetime - 30
		if s.cfg.ReauthIntervalSeconds == 0 || s.cfg.ReauthIntervalSeconds > capSeconds {
			return capSeconds
		}
	}
	return s.cfg.ReauthIntervalSeconds
}

func (s *Session) authLifetimeIntervalSeconds() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.authLifetime
}

func secondsDuration(seconds int) time.Duration {
	if seconds <= 0 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

func childRekeyDelay(interval time.Duration) time.Duration {
	if interval <= 10*time.Second {
		return interval
	}
	return interval - time.Duration(mathrand.Int63n(int64(10*time.Second)))
}

func ikeReauthDelay(interval time.Duration) time.Duration {
	if interval <= 0 {
		return 0
	}
	jitterBase := interval / 10
	if jitterBase <= 0 {
		return interval
	}
	return interval + time.Duration(mathrand.Int63n(int64(jitterBase)))
}

func optionalContext(ctxs ...context.Context) context.Context {
	for _, ctx := range ctxs {
		if ctx != nil {
			return ctx
		}
	}
	return context.Background()
}

func uint32Bytes(v uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, v)
	return out
}

type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*Session
}

func NewSessionManager() *SessionManager {
	return &SessionManager{sessions: make(map[string]*Session)}
}

func (m *SessionManager) Start(context.Context) error {
	return ErrNotImplemented
}

func (m *SessionManager) Stop() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	sessions := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		if s != nil {
			sessions = append(sessions, s)
		}
	}
	m.mu.Unlock()
	var firstErr error
	for _, s := range sessions {
		if err := s.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *SessionManager) Get(id string) *Session {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sessions[id]
}

func Unsupported(feature string) error {
	if feature == "" {
		return ErrNotImplemented
	}
	return fmt.Errorf("%s: %w", feature, ErrNotImplemented)
}

func buildAlgorithmPlan(cfg *Config) algorithmPlan {
	if cfg == nil {
		return algorithmPlan{Policy: "default", Allowed: map[string]bool{"esp": true, "ike": true}, Encryption: true}
	}
	policy := normalizeAlgorithmPolicy(cfg.AlgorithmPolicy)
	plan := algorithmPlan{
		Policy:     policy,
		Allowed:    make(map[string]bool),
		Encryption: cfg.AllowEncryption && policy != "plain",
	}
	if !plan.Encryption {
		return plan
	}
	proposals := append([]string(nil), cfg.IKEProposals...)
	proposals = append(proposals, cfg.ESPProposals...)
	if len(proposals) == 0 {
		plan.Allowed["ike"] = true
		plan.Allowed["esp"] = true
		return plan
	}
	for _, proposal := range proposals {
		name := normalizeLegacyName(proposal)
		switch {
		case strings.Contains(name, "esp"):
			plan.Allowed["esp"] = true
		case strings.Contains(name, "ike"):
			plan.Allowed["ike"] = true
		default:
			plan.Allowed["ike"] = true
			plan.Allowed["esp"] = true
		}
	}
	return plan
}

func (s *Session) configureDefaultAlgorithms() {
	if s == nil {
		return
	}
	prfID := ikev2.PRF_HMAC_SHA2_256
	encKeyLen := 32
	integKeyLen := 32
	proposals := append([]string(nil), s.cfg.IKEProposals...)
	if len(proposals) == 0 {
		proposals = []string{"aes256-sha256-prfsha256-modp2048"}
	}
	for _, proposal := range proposals {
		name := normalizeLegacyName(proposal)
		switch {
		case strings.Contains(name, "prfsha1"):
			prfID = ikev2.PRF_HMAC_SHA1
		case strings.Contains(name, "prfsha384"):
			prfID = ikev2.PRF_HMAC_SHA2_384
		case strings.Contains(name, "prfsha512"):
			prfID = ikev2.PRF_HMAC_SHA2_512
		case strings.Contains(name, "prfsha256"):
			prfID = ikev2.PRF_HMAC_SHA2_256
		}
		switch {
		case strings.Contains(name, "aes128"):
			encKeyLen = 16
		case strings.Contains(name, "aes192"):
			encKeyLen = 24
		case strings.Contains(name, "aes256"):
			encKeyLen = 32
		}
		switch {
		case strings.Contains(name, "sha1"):
			integKeyLen = 20
		case strings.Contains(name, "sha384"):
			integKeyLen = 48
		case strings.Contains(name, "sha512"):
			integKeyLen = 64
		case strings.Contains(name, "sha256"):
			integKeyLen = 32
		}
	}
	prf, err := enginecrypto.GetPRF(prfID)
	if err != nil {
		prf, _ = enginecrypto.GetPRF(ikev2.PRF_HMAC_SHA2_256)
	}
	s.prf = prf
	s.encKeyLen = encKeyLen
	s.integKeyLen = integKeyLen
}

func (s *Session) applySelectedIKEProposal(sa *ikev2.EncryptedPayloadSA) error {
	if s == nil {
		return ErrNotImplemented
	}
	if sa == nil || len(sa.Proposals) == 0 {
		return &NegotiationError{Reason: "no IKE proposal selected"}
	}
	proposal := sa.Proposals[0]
	if proposal.ProtocolID != ikev2.ProtocolIKE {
		return &NegotiationError{Reason: "selected proposal is not IKE"}
	}
	prfID := uint16(0)
	encKeyLen := 0
	integKeyLen := 0
	for _, transform := range proposal.Transforms {
		switch transform.Type {
		case ikev2.TransformEncryption:
			encKeyLen = encryptionKeyLenBytes(transform)
		case ikev2.TransformPRF:
			prfID = transform.ID
		case ikev2.TransformIntegrity:
			integKeyLen = integrityKeyLenBytes(transform.ID)
		}
	}
	if prfID == 0 {
		return &NegotiationError{Reason: "selected IKE proposal missing PRF"}
	}
	prf, err := enginecrypto.GetPRF(prfID)
	if err != nil {
		return err
	}
	if encKeyLen == 0 {
		return &NegotiationError{Reason: "selected IKE proposal missing encryption key length"}
	}
	s.mu.Lock()
	s.prf = prf
	s.encKeyLen = encKeyLen
	s.integKeyLen = integKeyLen
	s.mu.Unlock()
	s.logSelectedIKEProposal(proposal)
	return nil
}

func (s *Session) swuLogFields(fields ...zap.Field) []zap.Field {
	out := make([]zap.Field, 0, len(fields)+2)
	if s != nil && s.cfg != nil {
		out = append(out,
			zap.String("trace_id", s.cfg.SessionID),
			zap.String("device_id", s.cfg.DeviceID),
		)
	}
	return append(out, fields...)
}

func (s *Session) logIKESAInitProposalProfile(retryProfile int, proposals []string, sa *ikev2.EncryptedPayloadSA) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("IKE SA_INIT 提议画像",
		s.swuLogFields(
			zap.Int("retry_profile", retryProfile),
			zap.Strings("offered_alg_set", ikeProposalLogLabels(sa)),
			zap.Strings("effective_alg_set", []string{"aes_cbc", "aes_gcm", "dh_modp/ecp", "prf_sha1/sha2", "sha1/sha2"}),
			zap.String("effective_cipher_policy", "balanced"),
			zap.Strings("configured_ike_proposals", append([]string(nil), proposals...)),
		)...,
	)
}

func (s *Session) logInvalidKEPayloadRetry(group uint16) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Warn("服务器要求切换 DH Group, 重新发起 SA_INIT",
		s.swuLogFields(zap.Uint16("preferred_group", group))...,
	)
}

func (s *Session) logSelectedIKEProposal(proposal ikev2.Proposal) {
	if s == nil || s.logger == nil {
		return
	}
	profile := selectedIKEProfileForLog(proposal)
	if proposal.Number == 1 && profile == "preferred" {
		return
	}
	s.logger.Warn("服务端未采用本地首选 IKE 画像，回落到 legacy 算法组合",
		s.swuLogFields(
			zap.Strings("configured_ike_proposals", configuredIKEProposalsForLog(s)),
			zap.String("selected_profile", profile),
			zap.String("selected_dh", selectedDHForLog(proposal)),
		)...,
	)
}

func (s *Session) logEAPAKAChallenge(identifier byte, attrs map[byte]*eap.Attribute) {
	if s == nil || s.logger == nil {
		return
	}
	_, hasCheckcode := attrs[eap.AttrCheckcode]
	_, hasResultInd := attrs[eap.AttrResultInd]
	_, hasBidding := attrs[eap.AttrBidding]
	fields := s.swuLogFields(
		zap.Uint8("eap_identifier", identifier),
		zap.Bool("has_at_checkcode", hasCheckcode),
		zap.Bool("has_at_result_ind", hasResultInd),
	)
	s.logger.Info("收到 EAP-AKA Challenge (4G 模式)", fields...)
	s.logger.Info("EAP 方法协商结果",
		s.swuLogFields(
			zap.String("server_selected_eap_method", "aka"),
			zap.Bool("has_at_bidding", hasBidding),
		)...,
	)
}

func (s *Session) logEAPSuccess() {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("收到 EAP Success", s.swuLogFields()...)
}

func (s *Session) logResponderAuthMissing() {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Warn("ePDG 未返回 AUTH payload",
		s.swuLogFields(zap.Bool("allow_missing", false))...,
	)
}

func (s *Session) logResponderAuthVerified() {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("ePDG Responder AUTH 校验通过", s.swuLogFields()...)
}

func (s *Session) logChildSANegotiated(proposal ikev2.Proposal, childSPIi, childSPIr uint32, spec childSAKeySpec) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("ePDG_SA_AUTH: IPsec ESP (Child SA) 算法协商成功",
		s.swuLogFields(
			zap.String("selected_esp", espProposalForLog(proposal)),
			zap.String("encryption", spec.encAlg),
			zap.String("integrity", spec.integAlg),
			zap.Uint32("spi_i", childSPIi),
			zap.Uint32("spi_r", childSPIr),
		)...,
	)
}

func (s *Session) logSessionEstablished(handshake time.Duration) {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("会话已建立",
		s.swuLogFields(zap.String("handshake", handshake.String()))...,
	)
}

func (s *Session) logUserspaceDataPlaneStarted() {
	if s == nil || s.logger == nil {
		return
	}
	s.logger.Info("userspace ESP 数据平面启动", s.swuLogFields()...)
}

func (s *Session) logSARekeyTimerParams() {
	if s == nil || s.logger == nil {
		return
	}
	childRekeyInterval := secondsDuration(s.childSARekeyIntervalSeconds())
	ikeRekeyInterval := secondsDuration(s.ikeSARekeyIntervalSeconds())
	s.logger.Info("SA Rekey 定时器启动参数",
		s.swuLogFields(
			zap.String("childRekeyInterval", childRekeyInterval.String()),
			zap.String("ikeRekeyInterval", ikeRekeyInterval.String()),
			zap.Int("authLifetime", s.authLifetimeIntervalSeconds()),
		)...,
	)
}

func configuredIKEProposalsForLog(s *Session) []string {
	if s == nil || s.cfg == nil || len(s.cfg.IKEProposals) == 0 {
		return append([]string(nil), DefaultIKEProposals...)
	}
	return append([]string(nil), s.cfg.IKEProposals...)
}

func ikeProposalLogLabels(sa *ikev2.EncryptedPayloadSA) []string {
	if sa == nil {
		return nil
	}
	out := make([]string, 0, len(sa.Proposals))
	for i, proposal := range sa.Proposals {
		number := int(proposal.Number)
		if number == 0 {
			number = i + 1
		}
		out = append(out, fmt.Sprintf("p%d:%s", number, ikeProposalForLog(proposal)))
	}
	return out
}

func ikeProposalForLog(proposal ikev2.Proposal) string {
	return strings.Join([]string{
		encryptionTransformForLog(findProposalTransform(proposal, ikev2.TransformEncryption)),
		integrityTransformForLog(findProposalTransform(proposal, ikev2.TransformIntegrity)),
		prfTransformForLog(findProposalTransform(proposal, ikev2.TransformPRF)),
		dhTransformForLog(findProposalTransform(proposal, ikev2.TransformDiffieHellman), false),
	}, "-")
}

func espProposalForLog(proposal ikev2.Proposal) string {
	parts := []string{encryptionTransformForLog(findProposalTransform(proposal, ikev2.TransformEncryption))}
	if integ := integrityTransformForLog(findProposalTransform(proposal, ikev2.TransformIntegrity)); integ != "none" {
		parts = append(parts, integ)
	}
	return strings.Join(parts, "-")
}

func selectedIKEProfileForLog(proposal ikev2.Proposal) string {
	integ := findProposalTransform(proposal, ikev2.TransformIntegrity)
	prf := findProposalTransform(proposal, ikev2.TransformPRF)
	dh := findProposalTransform(proposal, ikev2.TransformDiffieHellman)
	if integ != nil && integ.ID == ikev2.AUTH_HMAC_SHA1_96 {
		return "sha1_legacy"
	}
	if prf != nil && prf.ID == ikev2.PRF_HMAC_SHA1 {
		return "sha1_legacy"
	}
	if dh != nil && dh.ID == ikev2.DH_MODP1024 {
		return "dh_modp1024"
	}
	return "preferred"
}

func selectedDHForLog(proposal ikev2.Proposal) string {
	return dhTransformForLog(findProposalTransform(proposal, ikev2.TransformDiffieHellman), true)
}

func findProposalTransform(proposal ikev2.Proposal, transformType uint8) *ikev2.Transform {
	for i := range proposal.Transforms {
		if proposal.Transforms[i].Type == transformType {
			return &proposal.Transforms[i]
		}
	}
	return nil
}

func encryptionTransformForLog(t *ikev2.Transform) string {
	if t == nil {
		return "none"
	}
	switch t.ID {
	case ikev2.ENCR_AES_CBC:
		return "aes_cbc"
	case ikev2.ENCR_AES_GCM_16:
		return "aes_gcm"
	case ikev2.ENCR_AES_CTR:
		return "aes_ctr"
	default:
		return fmt.Sprintf("encr_%d", t.ID)
	}
}

func integrityTransformForLog(t *ikev2.Transform) string {
	if t == nil {
		return "none"
	}
	switch t.ID {
	case ikev2.AUTH_HMAC_SHA1_96:
		return "hmac_sha1_96"
	case ikev2.AUTH_HMAC_SHA2_256_128:
		return "hmac_sha2_256_128"
	case ikev2.AUTH_HMAC_SHA2_384_192:
		return "hmac_sha2_384_192"
	case ikev2.AUTH_HMAC_SHA2_512_256:
		return "hmac_sha2_512_256"
	default:
		return fmt.Sprintf("integ_%d", t.ID)
	}
}

func prfTransformForLog(t *ikev2.Transform) string {
	if t == nil {
		return "none"
	}
	switch t.ID {
	case ikev2.PRF_HMAC_SHA1:
		return "hmac_sha1"
	case ikev2.PRF_HMAC_SHA2_256:
		return "hmac_sha2_256"
	case ikev2.PRF_HMAC_SHA2_384:
		return "hmac_sha2_384"
	case ikev2.PRF_HMAC_SHA2_512:
		return "hmac_sha2_512"
	default:
		return fmt.Sprintf("prf_%d", t.ID)
	}
}

func dhTransformForLog(t *ikev2.Transform, upper bool) string {
	if t == nil {
		return "none"
	}
	label := ""
	switch t.ID {
	case ikev2.DH_MODP1024:
		label = "modp_1024"
	case ikev2.DH_MODP1536:
		label = "modp_1536"
	case ikev2.DH_MODP2048:
		label = "modp_2048"
	case ikev2.DH_MODP3072:
		label = "modp_3072"
	case ikev2.DH_MODP4096:
		label = "modp_4096"
	case ikev2.DH_ECP256:
		label = "ecp_256"
	case ikev2.DH_ECP384:
		label = "ecp_384"
	default:
		label = fmt.Sprintf("dh_%d", t.ID)
	}
	if upper {
		return strings.ToUpper(label)
	}
	return label
}

func encryptionKeyLenBytes(t ikev2.Transform) int {
	switch t.ID {
	case ikev2.ENCR_AES_CBC, ikev2.ENCR_AES_CTR, ikev2.ENCR_AES_GCM_16:
		if keyBits := transformKeyLengthBits(t); keyBits > 0 {
			return keyBits / 8
		}
		return 16
	default:
		return 0
	}
}

func transformKeyLengthBits(t ikev2.Transform) int {
	for _, attr := range t.Attributes {
		if attr.Type == ikev2.AttrKeyLength {
			return int(attr.Value)
		}
	}
	return 0
}

func integrityKeyLenBytes(id uint16) int {
	switch id {
	case 0:
		return 0
	case ikev2.AUTH_HMAC_SHA1_96:
		return 20
	case ikev2.AUTH_HMAC_SHA2_256_128:
		return 32
	case ikev2.AUTH_HMAC_SHA2_384_192:
		return 48
	case ikev2.AUTH_HMAC_SHA2_512_256:
		return 64
	default:
		return 0
	}
}

func nonceSeedForSKEYSEED(ni, nr []byte, prfKeyLen int) []byte {
	if prfKeyLen == 16 {
		return append(firstN(ni, 8), firstN(nr, 8)...)
	}
	return append(clone(ni), nr...)
}

func firstN(in []byte, n int) []byte {
	if len(in) < n {
		n = len(in)
	}
	return clone(in[:n])
}

func splitIKESAKeys(keymat []byte, prfKeyLen, integKeyLen, encKeyLen int) (*ikev2.IKESAKeys, error) {
	need := 3*prfKeyLen + 2*integKeyLen + 2*encKeyLen
	if len(keymat) < need {
		return nil, fmt.Errorf("ike key material too short: %d < %d", len(keymat), need)
	}
	off := 0
	take := func(n int) []byte {
		if n == 0 {
			return nil
		}
		out := clone(keymat[off : off+n])
		off += n
		return out
	}
	return &ikev2.IKESAKeys{
		SKD:  take(prfKeyLen),
		SKAi: take(integKeyLen),
		SKAr: take(integKeyLen),
		SKEi: take(encKeyLen),
		SKEr: take(encKeyLen),
		SKPi: take(prfKeyLen),
		SKPr: take(prfKeyLen),
	}, nil
}

func cloneIKESAKeys(in *ikev2.IKESAKeys) *ikev2.IKESAKeys {
	if in == nil {
		return nil
	}
	return &ikev2.IKESAKeys{
		SKD:  clone(in.SKD),
		SKAi: clone(in.SKAi),
		SKAr: clone(in.SKAr),
		SKEi: clone(in.SKEi),
		SKEr: clone(in.SKEr),
		SKPi: clone(in.SKPi),
		SKPr: clone(in.SKPr),
	}
}

func wipeIKESAKeys(keys *ikev2.IKESAKeys) {
	if keys == nil {
		return
	}
	enginecrypto.Wipe(keys.SKD)
	enginecrypto.Wipe(keys.SKAi)
	enginecrypto.Wipe(keys.SKAr)
	enginecrypto.Wipe(keys.SKEi)
	enginecrypto.Wipe(keys.SKEr)
	enginecrypto.Wipe(keys.SKPi)
	enginecrypto.Wipe(keys.SKPr)
}

func cloneEAPKeys(in eap.Keys) eap.Keys {
	return eap.Keys{
		MK:    clone(in.MK),
		KEncr: clone(in.KEncr),
		KAut:  clone(in.KAut),
		KRe:   clone(in.KRe),
		MSK:   clone(in.MSK),
		EMSK:  clone(in.EMSK),
	}
}

func firstPayloadType(payloads []ikev2.Payload) byte {
	for _, payload := range payloads {
		if payload != nil {
			return payload.Type()
		}
	}
	return ikev2.PayloadNone
}

func encryptIKEPlaintext(keys *ikev2.IKESAKeys, initiator bool, plain []byte) ([]byte, error) {
	key := ikeEncryptionKey(keys, initiator)
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, errors.New("unsupported IKE encryption key length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv, err := enginecrypto.RandomBytes(block.BlockSize())
	if err != nil {
		return nil, err
	}
	padded := padIKEPlaintext(plain, block.BlockSize())
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	out := make([]byte, 0, len(iv)+len(ciphertext))
	out = append(out, iv...)
	out = append(out, ciphertext...)
	return out, nil
}

func decryptIKECiphertext(keys *ikev2.IKESAKeys, initiator bool, encrypted []byte) ([]byte, error) {
	key := ikeEncryptionKey(keys, initiator)
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, errors.New("unsupported IKE encryption key length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	blockSize := block.BlockSize()
	if len(encrypted) < 2*blockSize {
		return nil, errors.New("IKE encrypted payload too short")
	}
	iv := encrypted[:blockSize]
	ciphertext := encrypted[blockSize:]
	if len(ciphertext)%blockSize != 0 {
		return nil, errors.New("IKE ciphertext is not block aligned")
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
	if len(plain) == 0 {
		return nil, errors.New("IKE plaintext is empty")
	}
	padLen := int(plain[len(plain)-1])
	payloadLen := len(plain) - padLen - 1
	if payloadLen < 0 {
		return nil, errors.New("IKE invalid padding")
	}
	return clone(plain[:payloadLen]), nil
}

func padIKEPlaintext(plain []byte, blockSize int) []byte {
	padLen := 0
	if rem := (len(plain) + 1) % blockSize; rem != 0 {
		padLen = blockSize - rem
	}
	out := make([]byte, 0, len(plain)+padLen+1)
	out = append(out, plain...)
	out = append(out, make([]byte, padLen)...)
	out = append(out, byte(padLen))
	return out
}

func ikeEncryptionKey(keys *ikev2.IKESAKeys, initiator bool) []byte {
	if keys == nil {
		return nil
	}
	if initiator {
		return keys.SKEi
	}
	return keys.SKEr
}

func ikeIntegrityKey(keys *ikev2.IKESAKeys, initiator bool) []byte {
	if keys == nil {
		return nil
	}
	if initiator {
		return keys.SKAi
	}
	return keys.SKAr
}

func ikeICVLength(keys *ikev2.IKESAKeys, initiator bool) int {
	switch len(ikeIntegrityKey(keys, initiator)) {
	case 20:
		return 12
	case 32:
		return 16
	case 48:
		return 24
	case 64:
		return 32
	default:
		return 0
	}
}

func ikeIntegritySum(keys *ikev2.IKESAKeys, initiator bool, data []byte) []byte {
	key := ikeIntegrityKey(keys, initiator)
	icvLen := ikeICVLength(keys, initiator)
	if icvLen == 0 || len(key) == 0 {
		return nil
	}
	mac := hmac.New(ikeIntegrityHash(key), key)
	_, _ = mac.Write(data)
	sum := mac.Sum(nil)
	if icvLen > len(sum) {
		icvLen = len(sum)
	}
	return sum[:icvLen]
}

func ikeIntegrityHash(key []byte) func() hash.Hash {
	switch len(key) {
	case 20:
		return sha1.New
	case 48:
		return sha512.New384
	case 64:
		return sha512.New
	default:
		return sha256.New
	}
}

func parsePRF(name string) (uint16, error) {
	return enginecrypto.ParsePRF(name)
}

// natDetectionAddrs returns the (local, remote) IP:port pairs the IKE SA's NAT-D
// hashes should cover, mirroring the binary's buildIKESAInitPacket (0x134eac0):
//
//   - remote = the DNS-resolved ePDG address the socket dials (socket.RemoteIP,
//     already resolved by ipsec.NewSocketManager) — not the raw FQDN, which
//     net.ParseIP cannot parse and previously caused the dest NAT-D to be dropped.
//   - local  = the socket's bound address; when bound to the wildcard (0.0.0.0),
//     a route probe (detectOutboundIPv4) discovers the egress IP toward the ePDG.
//
// When no socket is attached (unit tests), it falls back to cfg.LocalAddr /
// cfg.RemoteAddr. Safe to call without s.mu (socket getters are concurrency-safe).
func (s *Session) natDetectionAddrs() (localIP net.IP, localPort uint16, remoteIP net.IP, remotePort uint16) {
	rip, rp := parseAddrIPPort(s.cfg.RemoteAddr, 500)
	lip, lp := parseAddrIPPort(s.cfg.LocalAddr, 500)
	remoteIP, remotePort = rip, uint16(rp)
	localIP, localPort = lip, uint16(lp)
	if s.socket == nil {
		return
	}
	if r := s.socket.RemoteIP(); r != nil {
		remoteIP = r
	}
	if rp := s.socket.RemotePort(); rp > 0 {
		remotePort = uint16(rp)
	}
	if l := s.socket.LocalIP(); l != nil && !l.IsUnspecified() {
		localIP = l
	}
	if lp := s.socket.LocalPort(); lp > 0 {
		localPort = uint16(lp)
	}
	// Socket bound to wildcard: probe the kernel's chosen source IP toward the
	// ePDG (binary detectOutboundIPv4 0x134e6a0) so the source NAT-D is correct.
	if remoteIP != nil && (localIP == nil || localIP.IsUnspecified()) {
		if probed := detectOutboundIPv4(remoteIP, int(remotePort)); probed != nil {
			localIP = probed
		}
	}
	return
}

// detectOutboundIPv4 discovers the local source IP the kernel would use to reach
// remoteIP:port by opening a throwaway UDP "connection" and reading its
// LocalAddr. No packets are sent. Mirrors the binary's detectOutboundIPv4
// (0x134e6a0, 2-second timeout).
func detectOutboundIPv4(remoteIP net.IP, port int) net.IP {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(remoteIP.String(), strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if u, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		if v4 := u.IP.To4(); v4 != nil {
			return v4
		}
		return u.IP
	}
	return nil
}

func parseAddrIPPort(addr string, defaultPort int) (net.IP, int) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, defaultPort
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	} else if port, err := strconv.Atoi(portText); err == nil && port > 0 && port <= 65535 {
		defaultPort = port
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return nil, defaultPort
	}
	if v4 := ip.To4(); v4 != nil {
		return v4, defaultPort
	}
	return ip.To16(), defaultPort
}

func normalizeAlgorithmPolicy(policy string) string {
	policy = strings.ToLower(strings.TrimSpace(policy))
	switch policy {
	case "", "default", "auto":
		return "default"
	case "plain", "none", "disabled", "off":
		return "plain"
	default:
		return policy
	}
}

func normalizeLegacyName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.ReplaceAll(name, "_", "-")
	name = strings.ReplaceAll(name, "/", "-")
	return name
}

func (p algorithmPlan) effectiveAlgSetLabel() string {
	if p.Policy != "" && p.Policy != "default" {
		return p.Policy
	}
	if p.Allowed["ike"] && p.Allowed["esp"] {
		return "ike+esp"
	}
	if p.Allowed["ike"] {
		return "ike"
	}
	if p.Allowed["esp"] {
		return "esp"
	}
	return "none"
}

func (p algorithmPlan) allowsEncryption(kind string) bool {
	if !p.Encryption {
		return false
	}
	if len(p.Allowed) == 0 {
		return true
	}
	return p.Allowed[strings.ToLower(kind)]
}

func (p algorithmPlan) policyLabel() string {
	if p.Policy == "" {
		return "default"
	}
	return p.Policy
}

func randomUint64() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		if x := binary.BigEndian.Uint64(b[:]); x != 0 {
			return x
		}
	}
	return 1
}

func randomUint32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		if x := binary.BigEndian.Uint32(b[:]); x != 0 {
			return x
		}
	}
	return 1
}

func clone(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
