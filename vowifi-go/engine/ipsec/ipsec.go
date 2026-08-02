package ipsec

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

const (
	NextHeaderIPv4   byte = 4
	NextHeaderIPv6   byte = 41
	NextHeaderNoNext byte = 59

	NonESPMarkerSize = 4
	NATKeepaliveByte = 0xff

	// IKEv2 header field offsets/lengths used by the receive demux.
	ikeHeaderLen      = 28
	ikeVersionOffset  = 17 // version byte within the IKE header
	ikeVersionByte    = 0x20
	ikeExchangeOffset = 18 // exchange-type byte within the IKE header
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

func Encapsulate(sa *SecurityAssociation, payload []byte) ([]byte, error) {
	return EncapsulateWithNextHeader(sa, payload, NextHeaderIPv4)
}

func EncapsulateWithNextHeader(sa *SecurityAssociation, payload []byte, nextHeader byte) ([]byte, error) {
	if sa == nil {
		return nil, errors.New("nil security association")
	}
	seq, err := sa.NextSequenceNumber()
	if err != nil {
		return nil, err
	}
	return EncapsulateWithNextHeaderInto(nil, sa, seq, payload, nextHeader)
}

func EncapsulateInto(dst []byte, sa *SecurityAssociation, seq uint32, payload []byte) ([]byte, error) {
	return EncapsulateWithNextHeaderInto(dst, sa, seq, payload, NextHeaderIPv4)
}

func EncapsulateWithNextHeaderInto(dst []byte, sa *SecurityAssociation, seq uint32, payload []byte, nextHeader byte) ([]byte, error) {
	if sa == nil {
		return nil, errors.New("nil security association")
	}
	if sa.IsAEAD {
		return encapsulateAEADWithNextHeaderInto(dst, sa, seq, payload, nextHeader)
	}
	if isNullEncryption(sa.EncryptionAlg) {
		return encapsulateNullWithNextHeaderInto(dst, sa, seq, payload, nextHeader)
	}
	block, err := sa.cipher()
	if err != nil {
		return nil, err
	}
	blockSize := block.BlockSize()
	paddedLen := paddedPayloadLen(len(payload), blockSize)
	plain := make([]byte, paddedLen)
	copy(plain, payload)
	padLen := paddedLen - len(payload) - 2
	for i := 0; i < padLen; i++ {
		plain[len(payload)+i] = byte(i + 1)
	}
	plain[paddedLen-2] = byte(padLen)
	plain[paddedLen-1] = nextHeader

	iv := make([]byte, blockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	ciphertext := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, plain)

	out := dst
	out = append(out, make([]byte, 8)...)
	binary.BigEndian.PutUint32(out[len(out)-8:len(out)-4], sa.SPI)
	binary.BigEndian.PutUint32(out[len(out)-4:], seq)
	out = append(out, iv...)
	out = append(out, ciphertext...)
	out = append(out, integritySum(sa, out)...)
	return out, nil
}

func Decapsulate(sa *SecurityAssociation, packet []byte) ([]byte, error) {
	payload, _, err := DecapsulateWithNextHeader(sa, packet)
	return payload, err
}

func DecapsulateWithNextHeader(sa *SecurityAssociation, packet []byte) ([]byte, byte, error) {
	return DecapsulateWithNextHeaderInto(nil, sa, packet)
}

func DecapsulateWithNextHeaderInto(dst []byte, sa *SecurityAssociation, packet []byte) ([]byte, byte, error) {
	if sa == nil {
		return nil, 0, errors.New("nil security association")
	}
	if sa.IsAEAD {
		return decapsulateAEADWithNextHeaderInto(dst, sa, packet)
	}
	if isNullEncryption(sa.EncryptionAlg) {
		return decapsulateNullWithNextHeaderInto(dst, sa, packet)
	}
	block, err := sa.cipher()
	if err != nil {
		return nil, 0, err
	}
	icvLen := sa.effectiveICVLength()
	minLen := 8 + block.BlockSize() + icvLen + block.BlockSize()
	if len(packet) < minLen {
		return nil, 0, ErrPacketTooShort
	}
	if binary.BigEndian.Uint32(packet[0:4]) != sa.SPI {
		return nil, 0, fmt.Errorf("ESP SPI mismatch")
	}
	if icvLen > 0 {
		body, got := packet[:len(packet)-icvLen], packet[len(packet)-icvLen:]
		want := integritySum(sa, body)
		if !hmac.Equal(got, want) {
			return nil, 0, ErrIntegrity
		}
	}
	// RFC 4303 §3.4.3: replay is checked only after authentication.
	if err := checkReplay(sa, packet); err != nil {
		return nil, 0, err
	}
	encrypted := packet[8 : len(packet)-icvLen]
	iv := encrypted[:block.BlockSize()]
	ciphertext := encrypted[block.BlockSize():]
	if len(ciphertext) == 0 || len(ciphertext)%block.BlockSize() != 0 {
		return nil, 0, ErrPacketTooShort
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
	if len(plain) < 2 {
		return nil, 0, ErrInvalidPadding
	}
	padLen := int(plain[len(plain)-2])
	nextHeader := plain[len(plain)-1]
	payloadLen := len(plain) - padLen - 2
	if payloadLen < 0 {
		return nil, 0, ErrInvalidPadding
	}
	// RFC 4303 §2.4 makes pad-byte value verification optional (a "SHOULD"), and
	// the datagram is already authenticated above, so — matching the binary
	// (ipsec.DecapsulateWithNextHeaderInto 0x12f00e0, which only checks that
	// padLen fits via the payloadLen < 0 guard above) — we do not require an
	// exact 1,2,3,… sequence. Enforcing it would drop authenticated inbound ESP
	// from a peer using a different padding convention.
	dst = append(dst, plain[:payloadLen]...)
	return dst, nextHeader, nil
}

func encapsulateNullWithNextHeaderInto(dst []byte, sa *SecurityAssociation, seq uint32, payload []byte, nextHeader byte) ([]byte, error) {
	paddedLen := paddedPayloadLen(len(payload), 4)
	plain := make([]byte, paddedLen)
	copy(plain, payload)
	padLen := paddedLen - len(payload) - 2
	for i := 0; i < padLen; i++ {
		plain[len(payload)+i] = byte(i + 1)
	}
	plain[paddedLen-2] = byte(padLen)
	plain[paddedLen-1] = nextHeader

	out := dst
	out = append(out, make([]byte, 8)...)
	binary.BigEndian.PutUint32(out[len(out)-8:len(out)-4], sa.SPI)
	binary.BigEndian.PutUint32(out[len(out)-4:], seq)
	out = append(out, plain...)
	out = append(out, integritySum(sa, out)...)
	return out, nil
}

func decapsulateNullWithNextHeaderInto(dst []byte, sa *SecurityAssociation, packet []byte) ([]byte, byte, error) {
	icvLen := sa.effectiveICVLength()
	if len(packet) < 8+2+icvLen {
		return nil, 0, ErrPacketTooShort
	}
	if binary.BigEndian.Uint32(packet[0:4]) != sa.SPI {
		return nil, 0, fmt.Errorf("ESP SPI mismatch")
	}
	if icvLen > 0 {
		body, got := packet[:len(packet)-icvLen], packet[len(packet)-icvLen:]
		want := integritySum(sa, body)
		if !hmac.Equal(got, want) {
			return nil, 0, ErrIntegrity
		}
	}
	if err := checkReplay(sa, packet); err != nil {
		return nil, 0, err
	}
	plain := packet[8 : len(packet)-icvLen]
	if len(plain) < 2 {
		return nil, 0, ErrInvalidPadding
	}
	padLen := int(plain[len(plain)-2])
	nextHeader := plain[len(plain)-1]
	payloadLen := len(plain) - padLen - 2
	if payloadLen < 0 {
		return nil, 0, ErrInvalidPadding
	}
	dst = append(dst, plain[:payloadLen]...)
	return dst, nextHeader, nil
}

func EncapsulationLayout(payloadLen, blockSize, icvLen int) (headerLen, ivLen, paddedLen, totalLen int) {
	paddedLen = paddedPayloadLen(payloadLen, blockSize)
	headerLen = 8
	ivLen = blockSize
	totalLen = headerLen + ivLen + paddedLen + icvLen
	return
}

func encapsulationLayout(payloadLen, blockSize, icvLen int) (int, int, int, int) {
	return EncapsulationLayout(payloadLen, blockSize, icvLen)
}

func paddedPayloadLen(payloadLen, blockSize int) int {
	n := payloadLen + 2
	if rem := n % blockSize; rem != 0 {
		n += blockSize - rem
	}
	return n
}

func encapsulateAEADWithNextHeaderInto(dst []byte, sa *SecurityAssociation, seq uint32, payload []byte, nextHeader byte) ([]byte, error) {
	aead, err := sa.aead()
	if err != nil {
		return nil, err
	}
	paddedLen := paddedPayloadLen(len(payload), 4)
	plain := make([]byte, paddedLen)
	copy(plain, payload)
	padLen := paddedLen - len(payload) - 2
	for i := 0; i < padLen; i++ {
		plain[len(payload)+i] = byte(i + 1)
	}
	plain[paddedLen-2] = byte(padLen)
	plain[paddedLen-1] = nextHeader

	salt, err := sa.aeadSalt()
	if err != nil {
		return nil, err
	}
	iv := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	nonce := make([]byte, 0, len(salt)+len(iv))
	nonce = append(nonce, salt...)
	nonce = append(nonce, iv...)

	out := dst
	out = append(out, make([]byte, 8)...)
	binary.BigEndian.PutUint32(out[len(out)-8:len(out)-4], sa.SPI)
	binary.BigEndian.PutUint32(out[len(out)-4:], seq)
	aad := out[len(out)-8:]
	out = append(out, iv...)
	out = aead.Seal(out, nonce, plain, aad)
	return out, nil
}

func decapsulateAEADWithNextHeaderInto(dst []byte, sa *SecurityAssociation, packet []byte) ([]byte, byte, error) {
	aead, err := sa.aead()
	if err != nil {
		return nil, 0, err
	}
	if len(packet) < 8+8+aead.Overhead() {
		return nil, 0, ErrPacketTooShort
	}
	if binary.BigEndian.Uint32(packet[0:4]) != sa.SPI {
		return nil, 0, fmt.Errorf("ESP SPI mismatch")
	}
	salt, err := sa.aeadSalt()
	if err != nil {
		return nil, 0, err
	}
	iv := packet[8:16]
	nonce := make([]byte, 0, len(salt)+len(iv))
	nonce = append(nonce, salt...)
	nonce = append(nonce, iv...)
	plain, err := aead.Open(nil, nonce, packet[16:], packet[:8])
	if err != nil {
		return nil, 0, ErrIntegrity
	}
	// RFC 4303 §3.4.3: replay is checked only after authentication.
	if err := checkReplay(sa, packet); err != nil {
		return nil, 0, err
	}
	if len(plain) < 2 {
		return nil, 0, ErrInvalidPadding
	}
	padLen := int(plain[len(plain)-2])
	nextHeader := plain[len(plain)-1]
	payloadLen := len(plain) - padLen - 2
	if payloadLen < 0 {
		return nil, 0, ErrInvalidPadding
	}
	// RFC 4303 §2.4 makes pad-byte value verification optional (a "SHOULD"), and
	// the datagram is already authenticated above, so — matching the binary
	// (ipsec.DecapsulateWithNextHeaderInto 0x12f00e0, which only checks that
	// padLen fits via the payloadLen < 0 guard above) — we do not require an
	// exact 1,2,3,… sequence. Enforcing it would drop authenticated inbound ESP
	// from a peer using a different padding convention.
	dst = append(dst, plain[:payloadLen]...)
	return dst, nextHeader, nil
}

func (sa *SecurityAssociation) aead() (cipher.AEAD, error) {
	key, _, err := sa.aeadKeyAndSalt()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrUnsupportedCipher
	}
	return cipher.NewGCMWithTagSize(block, 16)
}

func (sa *SecurityAssociation) aeadSalt() ([]byte, error) {
	_, salt, err := sa.aeadKeyAndSalt()
	return salt, err
}

func (sa *SecurityAssociation) aeadKeyAndSalt() ([]byte, []byte, error) {
	if sa == nil {
		return nil, nil, errors.New("nil security association")
	}
	key := sa.EncryptionKey
	if len(key) == 20 || len(key) == 28 || len(key) == 36 {
		return key[:len(key)-4], key[len(key)-4:], nil
	}
	if len(key) == 16 || len(key) == 24 || len(key) == 32 {
		if len(sa.IntegrityKey) == 4 {
			return key, sa.IntegrityKey, nil
		}
	}
	return nil, nil, ErrUnsupportedCipher
}

func (sa *SecurityAssociation) cipher() (cipher.Block, error) {
	if sa == nil {
		return nil, errors.New("nil security association")
	}
	label, _ := sa.EncryptionAlg.(string)
	switch label {
	case "", "aes-cbc":
		if len(sa.EncryptionKey) != 16 && len(sa.EncryptionKey) != 24 && len(sa.EncryptionKey) != 32 {
			return nil, ErrUnsupportedCipher
		}
		return aes.NewCipher(sa.EncryptionKey)
	case "3des-cbc", "des-ede3-cbc":
		if len(sa.EncryptionKey) != 24 {
			return nil, ErrUnsupportedCipher
		}
		return des.NewTripleDESCipher(sa.EncryptionKey)
	default:
		return nil, ErrUnsupportedCipher
	}
}

func (sa *SecurityAssociation) effectiveICVLength() int {
	if sa == nil {
		return 0
	}
	if sa.IsAEAD {
		return 16
	}
	if sa.ICVLength > 0 {
		return sa.ICVLength
	}
	return icvLength(sa.IntegrityAlg)
}

func integritySum(sa *SecurityAssociation, data []byte) []byte {
	icvLen := sa.effectiveICVLength()
	if icvLen == 0 {
		return nil
	}
	mac := hmac.New(hashForAlg(sa.IntegrityAlg), sa.IntegrityKey)
	mac.Write(data)
	sum := mac.Sum(nil)
	if icvLen > len(sum) {
		icvLen = len(sum)
	}
	return sum[:icvLen]
}

// hashForAlg selects the HMAC hash for a CBC Child SA's integrity algorithm.
// alg is the negotiated integrity-algorithm label (e.g. "hmac-sha256-128"). It
// type-asserts to string rather than fmt.Sprint-ing the value: a non-string
// (a programming error) used to route onto whatever hash whose name appeared as
// a substring of its formatted form; it now falls through to the SHA-256
// default explicitly. Exact label matching also avoids substring collisions.
func hashForAlg(alg any) func() hash.Hash {
	label, _ := alg.(string)
	switch label {
	case "hmac-md5-96":
		return md5.New
	case "hmac-sha1-96":
		return sha1.New
	case "hmac-sha384-192":
		return sha512.New384
	case "hmac-sha512-256":
		return sha512.New
	default:
		return sha256.New
	}
}

func icvLength(alg any) int {
	label, _ := alg.(string)
	switch label {
	case "none":
		return 0
	case "hmac-md5-96":
		return 12
	case "hmac-sha1-96":
		return 12
	case "hmac-sha384-192":
		return 24
	case "hmac-sha512-256":
		return 32
	default:
		return 16
	}
}

func isNullEncryption(alg any) bool {
	label, _ := alg.(string)
	switch label {
	case "null", "cipher-null", "cipher_null", "ecb(cipher_null)":
		return true
	default:
		return false
	}
}

type Packet struct {
	Addr *net.UDPAddr
	Data []byte
}

type ESPPacket = Packet
type IKEPacket = Packet

type NetEvent struct {
	Type    string
	Err     error
	Addr    *net.UDPAddr
	Message string
	OldPort int
	NewPort int
}

type SocketManager struct {
	localAddr  *net.UDPAddr
	remoteAddr *net.UDPAddr
	remoteMu   sync.RWMutex
	conn       *net.UDPConn
	ikePackets chan Packet
	espPackets chan Packet
	netEvents  chan NetEvent
	done       chan struct{}
	once       sync.Once
	// Drop/deliver counters, matching the binary's readLoop (0x12f30c0). Sends to
	// the IKE/ESP channels are non-blocking: if the consumer lags the datagram is
	// dropped (and counted) rather than stalling the reader — which would also
	// stall the other traffic class on the shared UDP conn.
	droppedIKE  uint64
	droppedESP  uint64
	receivedESP uint64
	receivedIKE uint64
}

func NewSocketManager(localAddr, remoteAddr string) (*SocketManager, error) {
	laddr, err := net.ResolveUDPAddr("udp", localAddr)
	if err != nil {
		return nil, err
	}
	raddr, err := net.ResolveUDPAddr("udp", remoteAddr)
	if err != nil {
		return nil, err
	}
	return &SocketManager{
		localAddr:  laddr,
		remoteAddr: raddr,
		ikePackets: make(chan Packet, 16),
		espPackets: make(chan Packet, 16),
		netEvents:  make(chan NetEvent, 8),
		done:       make(chan struct{}),
	}, nil
}

func ResolveUDPAddrAll(network, address string) ([]*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			return nil, err
		}
	}
	out := make([]*net.UDPAddr, 0, len(ips))
	for _, ip := range ips {
		addr, err := net.ResolveUDPAddr(network, net.JoinHostPort(ip.String(), port))
		if err != nil {
			return nil, err
		}
		out = append(out, addr)
	}
	return out, nil
}

func (m *SocketManager) Start(ctx context.Context) error {
	if m == nil {
		return nil
	}
	conn, err := net.ListenUDP("udp", m.localAddr)
	if err != nil {
		return err
	}
	m.conn = conn
	go m.readLoop(ctx)
	return nil
}

func (m *SocketManager) Stop() error {
	if m == nil {
		return nil
	}
	m.once.Do(func() {
		close(m.done)
		if m.conn != nil {
			_ = m.conn.Close()
		}
		close(m.ikePackets)
		close(m.espPackets)
		close(m.netEvents)
	})
	return nil
}

func (m *SocketManager) readLoop(ctx context.Context) {
	// IKE_AUTH frames carrying a full certificate chain can be far larger than
	// a single MTU; a 4096 read buffer silently truncated them. 65535 covers
	// the maximum UDP/Jumbogram sizes an ePDG will send.
	buf := make([]byte, 65535)
	for {
		n, addr, err := m.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-m.done:
			case <-ctx.Done():
			default:
				select {
				case m.netEvents <- NetEvent{Type: "read_error", Err: err}:
				default:
				}
			}
			return
		}
		m.trackRemotePort(addr)
		data := copyDatagramBytes(buf[:n])
		if isNATKeepalivePayload(data) {
			continue
		}
		// Demux is port-agnostic, matching the binary's parseIKEPayload
		// (0x12f17e0): a non-ESP marker + valid IKE header, or a valid IKE
		// header at offset 0; otherwise ESP. This is reliable on any port (the
		// version+exchange-type check rejects random ESP ciphertext at ~1/16384),
		// so there is no port special-casing on receive.
		payload, isIKE := parseIKEPayload(data)
		if isIKE {
			m.deliver(addr, payload, m.ikePackets, &m.receivedIKE, &m.droppedIKE)
			continue
		}
		// ESP. A leading non-ESP marker on a non-IKE packet is malformed; strip
		// it like the binary before delivering, so the ESP consumer sees a raw
		// ESP datagram.
		esp := data
		if len(data) >= NonESPMarkerSize && binary.BigEndian.Uint32(data[:NonESPMarkerSize]) == 0 {
			esp = data[NonESPMarkerSize:]
		}
		m.deliver(addr, esp, m.espPackets, &m.receivedESP, &m.droppedESP)
	}
}

// deliver sends a packet on ch without blocking. If the consumer has fallen
// behind and the channel is full the packet is dropped (and counted) rather than
// stalling the read loop — which would also stall the other traffic class on the
// shared UDP conn. Matches the binary's selectnbsend + dropped* counters.
func (m *SocketManager) deliver(addr *net.UDPAddr, data []byte, ch chan Packet, received, dropped *uint64) {
	select {
	case ch <- Packet{Addr: addr, Data: data}:
		atomic.AddUint64(received, 1)
	default:
		atomic.AddUint64(dropped, 1)
	}
}

func (m *SocketManager) trackRemotePort(addr *net.UDPAddr) {
	if m == nil || addr == nil || addr.Port <= 0 {
		return
	}
	m.remoteMu.Lock()
	if m.remoteAddr == nil || !m.remoteAddr.IP.Equal(addr.IP) || m.remoteAddr.Port == addr.Port {
		m.remoteMu.Unlock()
		return
	}
	oldPort := m.remoteAddr.Port
	m.remoteAddr.Port = addr.Port
	m.remoteMu.Unlock()

	msg := fmt.Sprintf("NAT port changed %d -> %d", oldPort, addr.Port)
	select {
	case m.netEvents <- NetEvent{
		Type:    "nat_port_changed",
		Addr:    cloneUDPAddr(addr),
		Message: msg,
		OldPort: oldPort,
		NewPort: addr.Port,
	}:
	default:
	}
}

func (m *SocketManager) SendIKE(data []byte) error {
	if m == nil || m.conn == nil {
		return errors.New("socket manager not started")
	}
	remote := m.remoteUDPAddr()
	if remote == nil {
		return errors.New("remote address unavailable")
	}
	_, err := m.conn.WriteToUDP(prepareIKEUDPPayload(data, remote.Port), remote)
	return err
}

func (m *SocketManager) SendESP(data []byte) error {
	if m == nil || m.conn == nil {
		return errors.New("socket manager not started")
	}
	remote := m.remoteUDPAddr()
	if remote == nil {
		return errors.New("remote address unavailable")
	}
	_, err := m.conn.WriteToUDP(data, remote)
	return err
}

func (m *SocketManager) SendNATKeepalive() error {
	if m == nil || m.conn == nil {
		return errors.New("socket manager not started")
	}
	remote := m.remoteUDPAddr()
	if remote == nil {
		return errors.New("remote address unavailable")
	}
	_, err := m.conn.WriteToUDP([]byte{NATKeepaliveByte}, remote)
	return err
}

func (m *SocketManager) IKEPackets() <-chan Packet {
	if m == nil {
		return nil
	}
	return m.ikePackets
}

func (m *SocketManager) ESPPackets() <-chan Packet {
	if m == nil {
		return nil
	}
	return m.espPackets
}

func (m *SocketManager) NetEventsChan() <-chan NetEvent {
	if m == nil {
		return nil
	}
	return m.netEvents
}

func (m *SocketManager) ReceiveIKE(ctx context.Context) (Packet, error) {
	select {
	case pkt, ok := <-m.IKEPackets():
		if !ok {
			return Packet{}, context.Canceled
		}
		return pkt, nil
	case <-ctx.Done():
		return Packet{}, ctx.Err()
	}
}

func (m *SocketManager) ReceiveESP(ctx context.Context) (Packet, error) {
	select {
	case pkt, ok := <-m.ESPPackets():
		if !ok {
			return Packet{}, context.Canceled
		}
		return pkt, nil
	case <-ctx.Done():
		return Packet{}, ctx.Err()
	}
}

func (m *SocketManager) SetRemotePort(port int) {
	if m != nil && m.remoteAddr != nil {
		m.remoteMu.Lock()
		m.remoteAddr.Port = port
		m.remoteMu.Unlock()
	}
}

func (m *SocketManager) LocalPort() int {
	if m == nil || m.localAddr == nil {
		return 0
	}
	if m.conn != nil {
		return m.conn.LocalAddr().(*net.UDPAddr).Port
	}
	return m.localAddr.Port
}

func (m *SocketManager) RemotePort() int {
	if m == nil || m.remoteAddr == nil {
		return 0
	}
	m.remoteMu.RLock()
	defer m.remoteMu.RUnlock()
	return m.remoteAddr.Port
}

func (m *SocketManager) LocalIP() net.IP {
	if m == nil || m.localAddr == nil {
		return nil
	}
	return m.localAddr.IP
}

func (m *SocketManager) RemoteIP() net.IP {
	if m == nil || m.remoteAddr == nil {
		return nil
	}
	m.remoteMu.RLock()
	defer m.remoteMu.RUnlock()
	return cloneIP(m.remoteAddr.IP)
}

func (m *SocketManager) LocalAddrString() string {
	if m == nil || m.localAddr == nil {
		return ""
	}
	if m.conn != nil {
		return m.conn.LocalAddr().String()
	}
	return m.localAddr.String()
}

func (m *SocketManager) RemoteAddrString() string {
	if m == nil || m.remoteAddr == nil {
		return ""
	}
	m.remoteMu.RLock()
	defer m.remoteMu.RUnlock()
	return m.remoteAddr.String()
}

func (m *SocketManager) Stats() map[string]any {
	return map[string]any{"local": m.LocalAddrString(), "remote": m.RemoteAddrString()}
}

func (m *SocketManager) remoteUDPAddr() *net.UDPAddr {
	if m == nil || m.remoteAddr == nil {
		return nil
	}
	m.remoteMu.RLock()
	defer m.remoteMu.RUnlock()
	return cloneUDPAddr(m.remoteAddr)
}

func cloneUDPAddr(addr *net.UDPAddr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	out := *addr
	out.IP = cloneIP(addr.IP)
	if addr.Zone != "" {
		out.Zone = addr.Zone
	}
	return &out
}

func cloneIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	return append(net.IP(nil), ip...)
}

func (m *SocketManager) RawFD() uintptr     { return 0 }
func (m *SocketManager) SetUDPEncap() error { return nil }

func ParseSockExtError([]byte) (NetEvent, error) {
	return NetEvent{}, errors.New("sock extended errors unavailable")
}

// parseIKEPayload classifies an inbound datagram as IKE or ESP exactly as the
// binary does (parseIKEPayload 0x12f17e0). It returns the IKE bytes (with any
// non-ESP marker stripped) and isIKE=true when the datagram is IKE; otherwise
// (nil,false) and the caller treats it as ESP.
//
// The rule is port-agnostic:
//   - A leading non-ESP marker (4 zero bytes) followed by a valid IKEv2 header
//     (NAT-T port 4500 framing) → IKE, marker stripped.
//   - Otherwise a valid IKEv2 header at offset 0 → IKE.
//
// "Valid IKEv2 header" means the version byte is 0x20 and the exchange-type
// byte is one of the four IKEv2 exchanges (34..37). Requiring both — not just
// the version nibble — makes a random-ESP false positive ~1/16384, so ESP is
// reliably classified on any port without the marker. There is no port-based
// special-casing on receive (the binary has none); the marker is added on send
// for the NAT-T port in prepareIKEUDPPayload.
func parseIKEPayload(data []byte) (payload []byte, isIKE bool) {
	if len(data) < NonESPMarkerSize {
		return nil, false
	}
	if binary.BigEndian.Uint32(data[:NonESPMarkerSize]) == 0 {
		// Non-ESP marker prefix; the IKE header begins at offset 4.
		if len(data) < NonESPMarkerSize+ikeHeaderLen ||
			data[4+ikeVersionOffset] != ikeVersionByte ||
			!isIKEExchangeType(data[4+ikeExchangeOffset]) {
			return nil, false
		}
		return data[NonESPMarkerSize:], true
	}
	if len(data) < ikeHeaderLen ||
		data[ikeVersionOffset] != ikeVersionByte ||
		!isIKEExchangeType(data[ikeExchangeOffset]) {
		return nil, false
	}
	return data, true
}

func isIKEExchangeType(b byte) bool {
	// IKEv2 exchange types: IKE_SA_INIT(34), IKE_AUTH(35), CREATE_CHILD_SA(36),
	// INFORMATIONAL(37). Matches the binary's `(b - 34) <= 3` check.
	return b >= 34 && b <= 37
}

func isNATKeepalivePayload(data []byte) bool {
	return len(data) == 1 && data[0] == NATKeepaliveByte
}

// prepareIKEUDPPayload prepends the 4-byte non-ESP marker when sending IKE over
// the NAT-T port 4500 (RFC 3948 §2), matching the binary's SendIKE port check.
func prepareIKEUDPPayload(data []byte, remotePort int) []byte {
	if remotePort == 4500 {
		return prependNonESPMarker(data)
	}
	return data
}

func prependNonESPMarker(data []byte) []byte {
	out := make([]byte, NonESPMarkerSize, NonESPMarkerSize+len(data))
	return append(out, data...)
}

func copyDatagramBytes(data []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	return out
}

type Socks5Config struct {
	Addr     string
	Username string
	Password string
}

type Socks5Transport struct {
	*SocketManager
	Config Socks5Config
}

func NewSocks5Transport(cfg Socks5Config, localAddr, remoteAddr string) (*Socks5Transport, error) {
	manager, err := NewSocketManager(localAddr, remoteAddr)
	if err != nil {
		return nil, err
	}
	return &Socks5Transport{SocketManager: manager, Config: cfg}, nil
}

func EncodeSocks5UDPDatagram(addr *net.UDPAddr, payload []byte) ([]byte, error) {
	if addr == nil {
		return nil, errors.New("nil UDP addr")
	}
	host := addr.IP.To4()
	atyp := byte(1)
	if host == nil {
		host = addr.IP.To16()
		atyp = 4
	}
	if host == nil {
		return nil, errors.New("invalid UDP addr IP")
	}
	out := []byte{0, 0, 0, atyp}
	out = append(out, host...)
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], uint16(addr.Port))
	out = append(out, port[:]...)
	out = append(out, payload...)
	return out, nil
}

func DecodeSocks5UDPDatagram(data []byte) (*net.UDPAddr, []byte, error) {
	if len(data) < 4 || data[2] != 0 {
		return nil, nil, errors.New("invalid socks5 UDP header")
	}
	off := 4
	var ip net.IP
	switch data[3] {
	case 1:
		if len(data) < off+4+2 {
			return nil, nil, ErrPacketTooShort
		}
		ip = net.IP(clone(data[off : off+4]))
		off += 4
	case 4:
		if len(data) < off+16+2 {
			return nil, nil, ErrPacketTooShort
		}
		ip = net.IP(clone(data[off : off+16]))
		off += 16
	default:
		return nil, nil, errors.New("unsupported socks5 address type")
	}
	port := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2
	return &net.UDPAddr{IP: ip, Port: port}, clone(data[off:]), nil
}

func clone(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
