package swu

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/iniwex5/vowifi-go/internal/eapaka"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"hash"
)

// ikeSAState owns negotiated IKE SA material and the handshake transcript.
type ikeSAState struct {
	spii uint64
	spir uint64
	ni   []byte
	nr   []byte
	dh   *ikev2.DiffieHellman

	// forcedDHGroup overrides the configured group after INVALID_KE_PAYLOAD.
	forcedDHGroup uint16
	prf           ikev2.PRF
	encKeyLen     int
	integKeyLen   int
	keys          *ikev2.IKESAKeys
	sendCookie    bool
	cookie        []byte

	ikeFragmentMTU int
	fragments      *fragmentBuffer
	msgBuffer      []byte
	respMsgBuffer  []byte
}

type decryptedEncryptedPacket struct {
	Packet         *ikev2.IKEPacket
	FirstPayload   byte
	Plaintext      []byte
	FragmentNumber uint16
	FragmentTotal  uint16
}

// ikeSAEncryptionState is the immutable wire state needed to encrypt or
// authenticate one IKE exchange. Keeping it separate from Session lets an IKE
// SA rekey prove the candidate SA before atomically replacing the active SA.
type ikeSAEncryptionState struct {
	SPIi uint64
	SPIr uint64
	Keys *ikev2.IKESAKeys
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
	s.mu.RLock()
	state := ikeSAEncryptionState{SPIi: s.spii, SPIr: s.spir, Keys: cloneIKESAKeys(s.keys)}
	s.mu.RUnlock()
	defer wipeIKESAKeys(state.Keys)
	return buildEncryptedPayloadPacketForState(state, exchangeType, messageID, outerPayload, fragmentNumber, fragmentTotal, initiator, flags, payloads)
}

func buildEncryptedPayloadPacketForState(state ikeSAEncryptionState, exchangeType byte, messageID uint32, outerPayload byte, fragmentNumber, fragmentTotal uint16, initiator bool, flags byte, payloads []ikev2.Payload) ([]byte, error) {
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
	encrypted, err := encryptIKEPlaintext(state.Keys, initiator, plain)
	if err != nil {
		return nil, err
	}

	payloadLen := 4 + len(encrypted)
	if outerPayload == ikev2.PayloadSKF {
		payloadLen += 4
	}
	header := &ikev2.IKEHeader{
		SPIi:         state.SPIi,
		SPIr:         state.SPIr,
		NextPayload:  outerPayload,
		Version:      ikev2.VersionIKEv2,
		ExchangeType: exchangeType,
		Flags:        flags,
		MessageID:    messageID,
		Length:       uint32(28 + payloadLen + ikeICVLength(state.Keys, initiator)),
	}
	out := header.Encode()
	payloadNext := firstPayload
	if outerPayload == ikev2.PayloadSKF && fragmentNumber != 1 {
		payloadNext = ikev2.PayloadNone
	}
	out = append(out, payloadNext, 0, 0, 0)
	binary.BigEndian.PutUint16(out[len(out)-2:], uint16(payloadLen+ikeICVLength(state.Keys, initiator)))
	if outerPayload == ikev2.PayloadSKF {
		var frag [4]byte
		binary.BigEndian.PutUint16(frag[0:2], fragmentNumber)
		binary.BigEndian.PutUint16(frag[2:4], fragmentTotal)
		out = append(out, frag[:]...)
	}
	out = append(out, encrypted...)
	out = append(out, ikeIntegritySum(state.Keys, initiator, out)...)
	return out, nil
}

func (s *Session) decryptEncryptedPacket(data []byte) (*decryptedEncryptedPacket, error) {
	return s.decryptEncryptedPacketFrom(data, false)
}

func (s *Session) decryptEncryptedPacketFrom(data []byte, initiator bool) (*decryptedEncryptedPacket, error) {
	if s == nil {
		return nil, ErrNotImplemented
	}
	s.mu.RLock()
	state := ikeSAEncryptionState{SPIi: s.spii, SPIr: s.spir, Keys: cloneIKESAKeys(s.keys)}
	s.mu.RUnlock()
	defer wipeIKESAKeys(state.Keys)
	return decryptEncryptedPacketFromState(data, initiator, state)
}

func decryptEncryptedPacketFromState(data []byte, initiator bool, state ikeSAEncryptionState) (*decryptedEncryptedPacket, error) {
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

	icvLen := ikeICVLength(state.Keys, initiator)
	if icvLen > 0 {
		if limit-bodyOff < icvLen {
			return nil, errors.New("IKE encrypted payload shorter than ICV")
		}
		want := ikeIntegritySum(state.Keys, initiator, data[:limit-icvLen])
		if !hmac.Equal(data[limit-icvLen:limit], want) {
			return nil, errors.New("IKE integrity check failed")
		}
	}
	encryptedEnd := limit - icvLen
	plain, err := decryptIKECiphertext(state.Keys, initiator, data[bodyOff:encryptedEnd])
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
	ikev2.Wipe(keys.SKD)
	ikev2.Wipe(keys.SKAi)
	ikev2.Wipe(keys.SKAr)
	ikev2.Wipe(keys.SKEi)
	ikev2.Wipe(keys.SKEr)
	ikev2.Wipe(keys.SKPi)
	ikev2.Wipe(keys.SKPr)
}

func cloneEAPKeys(in eapaka.Keys) eapaka.Keys {
	return eapaka.Keys{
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
	iv, err := ikev2.RandomBytes(block.BlockSize())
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
