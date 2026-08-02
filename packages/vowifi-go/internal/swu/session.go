package swu

import (
	"encoding/binary"
	"errors"
	"sync"

	"github.com/iniwex5/vowifi-go/internal/eapaka"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
	"go.uber.org/zap"
)

type Session struct {
	mu     sync.RWMutex
	cfg    *Config
	logger *zap.Logger

	sessionLifecycleState
	ikeSAState
	childSAState
	authenticationState
	controlPlaneState
	dataPlaneState
	maintenanceState
}

// sessionLifecycleState owns the tunnel-wide lifecycle and outer transport.
// Protocol-specific state lives in the feature components embedded by Session.
type sessionLifecycleState struct {
	oldIP       string
	newIP       string
	natDetected bool
	closed      bool
	established bool
	socket      swutransport.OuterTransport

	// onSessionDown, when set, is invoked instead of cancelling the session when
	// the peer tears the SA down or maintenance determines it is unreachable.
	onSessionDown       func()
	sessionDownSignaled bool
}

func NewSession(cfg *Config, logger *zap.Logger) *Session {
	if cfg == nil {
		cfg = &Config{}
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	session := &Session{
		cfg:    cfg,
		logger: logger,
		sessionLifecycleState: sessionLifecycleState{
			onSessionDown: cfg.OnSessionDown,
		},
		ikeSAState: ikeSAState{
			spii:           randomUint64(),
			spir:           cfg.SPIr,
			ikeFragmentMTU: 1280,
			fragments:      newFragmentBuffer(),
		},
		childSAState: childSAState{
			childSPIi: cfg.ChildSPIi,
		},
		authenticationState: authenticationState{
			fastReauthCtx: eapaka.NewFastReauthContext(),
			akaProvider:   cfg.AKAProvider,
		},
		controlPlaneState: controlPlaneState{
			ikeFrags: newIKEFragmentCollector(),
		},
		maintenanceState: maintenanceState{
			reauthTrigger: make(chan struct{}, 1),
		},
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
	defer ikev2.Wipe(skeyseed)

	seed := make([]byte, 0, len(s.ni)+len(s.nr)+16)
	seed = append(seed, s.ni...)
	seed = append(seed, s.nr...)
	var spiBytes [16]byte
	binary.BigEndian.PutUint64(spiBytes[0:8], s.spii)
	binary.BigEndian.PutUint64(spiBytes[8:16], s.spir)
	seed = append(seed, spiBytes[:]...)

	totalLen := 3*prfKeyLen + 2*s.integKeyLen + 2*s.encKeyLen
	keymat, err := ikev2.PrfPlus(s.prf, skeyseed, seed, totalLen)
	if err != nil {
		return err
	}
	defer ikev2.Wipe(keymat)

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

func (s *Session) setDHForTest(dh *ikev2.DiffieHellman) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.dh = dh
	s.mu.Unlock()
}
