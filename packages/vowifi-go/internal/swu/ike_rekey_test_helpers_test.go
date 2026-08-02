package swu

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
)

func responderDHForRekeyRequest(t *testing.T, req *ikeSARekeyRequest) (*ikev2.DiffieHellman, []byte) {
	t.Helper()
	if req == nil || req.DH == nil {
		t.Fatal("rekey request missing DH")
	}
	dh, err := ikev2.NewDiffieHellman(req.DH.Group)
	if err != nil {
		t.Fatalf("NewDiffieHellman responder: %v", err)
	}
	if err := dh.GenerateKey(); err != nil {
		t.Fatalf("responder GenerateKey: %v", err)
	}
	shared, err := dh.ComputeSharedSecret(req.DH.PublicKeyBytes())
	if err != nil {
		t.Fatalf("responder ComputeSharedSecret: %v", err)
	}
	return dh, clone(shared)
}

type ikeSARekeyTestPeer struct {
	Candidate        ikeSAEncryptionState
	Response         []byte
	RequestMessageID uint32
}

// buildIKESARekeyTestPeer derives the responder-side candidate independently
// from the client Session. Tests therefore cannot accidentally authenticate a
// candidate response using state that the implementation already installed.
func buildIKESARekeyTestPeer(oldPeer *Session, request []byte, responderSPI uint64, nonceByte byte) (*ikeSARekeyTestPeer, error) {
	if oldPeer == nil {
		return nil, errors.New("old IKE test peer unavailable")
	}
	decoded, err := oldPeer.decryptEncryptedPacketFrom(request, true)
	if err != nil {
		return nil, err
	}
	if decoded.Packet == nil || decoded.Packet.Header == nil ||
		decoded.Packet.Header.ExchangeType != ikev2.ExchangeCREATE_CHILD {
		return nil, errors.New("unexpected IKE SA rekey request")
	}
	var sa *ikev2.EncryptedPayloadSA
	var nonce *ikev2.EncryptedPayloadNonce
	var ke *ikev2.EncryptedPayloadKE
	for _, payload := range decoded.Packet.Payloads {
		switch p := payload.(type) {
		case *ikev2.EncryptedPayloadSA:
			sa = p
		case *ikev2.EncryptedPayloadNonce:
			nonce = p
		case *ikev2.EncryptedPayloadKE:
			ke = p
		}
	}
	if nonce == nil || len(nonce.Data) == 0 || ke == nil || len(ke.Data) == 0 {
		return nil, errors.New("IKE SA rekey request missing Nonce or KE")
	}
	var initiatorSPI uint64
	if sa != nil {
		for _, proposal := range sa.Proposals {
			if proposal.ProtocolID == ikev2.ProtocolIKE && len(proposal.SPI) == 8 {
				initiatorSPI = binary.BigEndian.Uint64(proposal.SPI)
				break
			}
		}
	}
	if initiatorSPI == 0 {
		return nil, errors.New("IKE SA rekey request missing initiator SPI")
	}
	dh, err := ikev2.NewDiffieHellman(ke.Group)
	if err != nil {
		return nil, err
	}
	if err := dh.GenerateKey(); err != nil {
		return nil, err
	}
	shared, err := dh.ComputeSharedSecret(ke.Data)
	if err != nil {
		return nil, err
	}
	oldPeer.mu.RLock()
	oldSKD := clone(oldPeer.keys.SKD)
	oldPeer.mu.RUnlock()
	defer ikev2.Wipe(oldSKD)
	responderNonce := bytes.Repeat([]byte{nonceByte}, 32)
	keys, err := oldPeer.generateIKESARekeyKeys(oldSKD, shared, nonce.Data, responderNonce, initiatorSPI, responderSPI)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			wipeIKESAKeys(keys)
		}
	}()
	responseSA, err := ikev2.CreateMultiProposalIKE("aes256-sha256-prfsha256-modp2048")
	if err != nil {
		return nil, err
	}
	responseSA.Proposals[0].SPI = uint64Bytes(responderSPI)
	response, err := oldPeer.buildEncryptedResponsePacket(
		ikev2.ExchangeCREATE_CHILD,
		decoded.Packet.Header.MessageID,
		[]ikev2.Payload{
			responseSA,
			&ikev2.EncryptedPayloadNonce{Data: responderNonce},
			&ikev2.EncryptedPayloadKE{Group: ke.Group, Data: dh.PublicKeyBytes()},
		},
	)
	if err != nil {
		return nil, err
	}
	success = true
	return &ikeSARekeyTestPeer{
		Candidate:        ikeSAEncryptionState{SPIi: initiatorSPI, SPIr: responderSPI, Keys: keys},
		Response:         response,
		RequestMessageID: decoded.Packet.Header.MessageID,
	}, nil
}

func uint64Bytes(v uint64) []byte {
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], v)
	return clone(out[:])
}

func readUDPDatagram(t *testing.T, conn *net.UDPConn) []byte {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 4096)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("ReadFromUDP: %v", err)
	}
	return clone(buf[:n])
}

func waitForCondition(t *testing.T, timeout time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}

func buildRawSKFPacketForTest(s *Session, exchangeType byte, messageID uint32, fragmentNumber, fragmentTotal uint16, firstPayload byte, plain []byte) ([]byte, error) {
	s.mu.RLock()
	spii, spir := s.spii, s.spir
	keys := cloneIKESAKeys(s.keys)
	s.mu.RUnlock()
	encrypted, err := encryptIKEPlaintext(keys, false, plain)
	if err != nil {
		return nil, err
	}
	payloadLen := 8 + len(encrypted)
	header := &ikev2.IKEHeader{
		SPIi:         spii,
		SPIr:         spir,
		NextPayload:  ikev2.PayloadSKF,
		Version:      ikev2.VersionIKEv2,
		ExchangeType: exchangeType,
		Flags:        ikev2.FlagResponse,
		MessageID:    messageID,
		Length:       uint32(28 + payloadLen + ikeICVLength(keys, false)),
	}
	out := header.Encode()
	out = append(out, firstPayload, 0, 0, 0)
	binary.BigEndian.PutUint16(out[len(out)-2:], uint16(payloadLen+ikeICVLength(keys, false)))
	var frag [4]byte
	binary.BigEndian.PutUint16(frag[0:2], fragmentNumber)
	binary.BigEndian.PutUint16(frag[2:4], fragmentTotal)
	out = append(out, frag[:]...)
	out = append(out, encrypted...)
	out = append(out, ikeIntegritySum(keys, false, out)...)
	return out, nil
}

func expectedIKEAuthData(prf ikev2.PRF, msk, skp, msg, nonce, idPayloadBody []byte) []byte {
	keyPad := prf.Compute(msk, []byte("Key Pad for IKEv2"))
	macedID := prf.Compute(skp, idPayloadBody)
	signedOctets := append(append(append([]byte{}, msg...), nonce...), macedID...)
	return prf.Compute(keyPad, signedOctets)
}
