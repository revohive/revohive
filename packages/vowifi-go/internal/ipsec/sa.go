package ipsec

import (
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
)

const (
	NextHeaderIPv4   byte = 4
	NextHeaderIPv6   byte = 41
	NextHeaderNoNext byte = 59
)

var (
	ErrPacketTooShort    = errors.New("ESP packet too short")
	ErrIntegrity         = errors.New("ESP integrity check failed")
	ErrInvalidPadding    = errors.New("ESP invalid padding")
	ErrUnsupportedCipher = errors.New("unsupported ESP cipher")
	ErrSequenceExhausted = errors.New("ESP sequence number space exhausted")
	ErrReplayDetected    = errors.New("ESP anti-replay check failed")
)

type SecurityAssociation struct {
	SPI            uint32
	EncryptionAlg  any
	EncryptionKey  []byte
	IntegrityAlg   any
	IntegrityKey   []byte
	SequenceNumber uint32
	IsAEAD         bool
	ICVLength      int
	// ReplayWindow, when set on an inbound SA, enforces a sliding RFC 4303
	// §3.4.3 anti-replay window. Outbound SAs leave it nil.
	ReplayWindow *AntiReplayWindow
}

// AntiReplayWindow is a sliding-window replay detector (≤64 entries). It is
// safe for concurrent use; Accept both checks and records a sequence number.
type AntiReplayWindow struct {
	mu      sync.Mutex
	size    uint
	bitmap  uint64
	highest uint32
	started bool
}

// NewAntiReplayWindow returns a window of the given size (clamped to [1,64],
// defaulting to 32). A non-positive size yields the default.
func NewAntiReplayWindow(size int) *AntiReplayWindow {
	if size <= 0 || size > 64 {
		size = 32
	}
	return &AntiReplayWindow{size: uint(size)}
}

// Accept reports whether seq is fresh (within the window and unseen) and, if so,
// records it. Sequence number 0 is never accepted (a sender never emits it).
func (w *AntiReplayWindow) Accept(seq uint32) bool {
	if w == nil {
		return true
	}
	if seq == 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.started {
		w.started = true
		w.highest = seq
		w.bitmap = 1
		return true
	}
	if seq > w.highest {
		shift := uint(seq - w.highest)
		if shift >= w.size {
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << shift) | 1
			w.bitmap &= (uint64(1) << w.size) - 1
		}
		w.highest = seq
		return true
	}
	diff := uint(w.highest - seq)
	if diff >= w.size {
		return false
	}
	bit := uint64(1) << diff
	if w.bitmap&bit != 0 {
		return false
	}
	w.bitmap |= bit
	return true
}

// checkReplay enforces the SA's anti-replay window against the ESP sequence
// number (packet[4:8]) after authentication. No-op when no window is attached.
func checkReplay(sa *SecurityAssociation, packet []byte) error {
	if sa == nil || sa.ReplayWindow == nil {
		return nil
	}
	if len(packet) < 8 {
		return ErrPacketTooShort
	}
	if !sa.ReplayWindow.Accept(binary.BigEndian.Uint32(packet[4:8])) {
		return ErrReplayDetected
	}
	return nil
}

func NewSecurityAssociation(spi uint32, encryptionAlg any, encryptionKey []byte, integrityAlg any, integrityKey []byte) *SecurityAssociation {
	return &SecurityAssociation{
		SPI:           spi,
		EncryptionAlg: encryptionAlg,
		EncryptionKey: clone(encryptionKey),
		IntegrityAlg:  integrityAlg,
		IntegrityKey:  clone(integrityKey),
		IsAEAD:        true,
		ICVLength:     16,
	}
}

func NewSecurityAssociationCBC(spi uint32, encryptionAlg any, encryptionKey []byte, integrityAlg any, integrityKey []byte) *SecurityAssociation {
	return &SecurityAssociation{
		SPI:           spi,
		EncryptionAlg: encryptionAlg,
		EncryptionKey: clone(encryptionKey),
		IntegrityAlg:  integrityAlg,
		IntegrityKey:  clone(integrityKey),
		ICVLength:     icvLength(integrityAlg),
	}
}

func (sa *SecurityAssociation) NextSequenceNumber() (uint32, error) {
	if sa == nil {
		return 0, errors.New("nil security association")
	}
	for {
		cur := atomic.LoadUint32(&sa.SequenceNumber)
		if cur == 0xFFFFFFFF {
			// 2^32-1 sent: the next value would wrap to 0. RFC 4303 §3.3.3
			// requires the SA be rekeyed before the counter wraps. Signal the
			// caller (who must trigger a Child SA rekey) instead of silently
			// wrapping, which would otherwise let an attacker inject replays.
			return 0, ErrSequenceExhausted
		}
		if atomic.CompareAndSwapUint32(&sa.SequenceNumber, cur, cur+1) {
			return cur + 1, nil
		}
	}
}
