package swu

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"testing"
	"time"
)

func TestBuildCreateChildSARekeyPacket(t *testing.T) {
	s := newChildSADataPlaneTestSession(t)
	req, err := s.buildCreateChildSARekeyPacket()
	if err != nil {
		t.Fatalf("buildCreateChildSARekeyPacket: %v", err)
	}
	if req.MessageID == 0 || req.ChildSPIi == 0 || req.ChildSPIi == s.childSPIi {
		t.Fatalf("unexpected request state: %#v current childSPIi %#x", req, s.childSPIi)
	}
	decoded, err := s.decryptEncryptedPacketFrom(req.Packet, true)
	if err != nil {
		t.Fatalf("decrypt CREATE_CHILD_SA request: %v", err)
	}
	if decoded.Packet.Header.ExchangeType != ikev2.ExchangeCREATE_CHILD {
		t.Fatalf("exchange = %d, want CREATE_CHILD", decoded.Packet.Header.ExchangeType)
	}
	if len(decoded.Packet.Payloads) != 5 {
		t.Fatalf("payload count = %d, want SA/Nonce/Notify/TSi/TSr", len(decoded.Packet.Payloads))
	}
	sa, ok := decoded.Packet.Payloads[0].(*ikev2.EncryptedPayloadSA)
	if !ok || len(sa.Proposals) == 0 || binary.BigEndian.Uint32(sa.Proposals[0].SPI) != req.ChildSPIi {
		t.Fatalf("SA payload = %#v req SPI %#x", decoded.Packet.Payloads[0], req.ChildSPIi)
	}
	nonce, ok := decoded.Packet.Payloads[1].(*ikev2.EncryptedPayloadNonce)
	if !ok || !bytes.Equal(nonce.Data, req.Nonce) || len(nonce.Data) != 32 {
		t.Fatalf("Nonce payload = %#v", decoded.Packet.Payloads[1])
	}
	notify, ok := decoded.Packet.Payloads[2].(*ikev2.EncryptedPayloadNotify)
	if !ok || notify.ProtocolID != ikev2.ProtocolESP || notify.NotifyType != ikev2.NotifyRekeySA ||
		!bytes.Equal(notify.SPI, uint32Bytes(req.OldChildSPIr)) {
		t.Fatalf("Notify payload = %#v old SPI %#x", decoded.Packet.Payloads[2], req.OldChildSPIr)
	}
	if _, ok := decoded.Packet.Payloads[3].(*ikev2.EncryptedPayloadTS); !ok {
		t.Fatalf("TSi payload = %T", decoded.Packet.Payloads[3])
	}
	if _, ok := decoded.Packet.Payloads[4].(*ikev2.EncryptedPayloadTS); !ok {
		t.Fatalf("TSr payload = %T", decoded.Packet.Payloads[4])
	}
}

func TestHandleCreateChildSARespInstallsRekeyedChildSA(t *testing.T) {
	s := newChildSADataPlaneTestSession(t)
	req, err := s.buildCreateChildSARekeyPacket()
	if err != nil {
		t.Fatalf("buildCreateChildSARekeyPacket: %v", err)
	}
	respNonce := bytes.Repeat([]byte{0x66}, 32)
	respSA := ikev2.CreateMultiProposalESP("aes256-sha256-prfsha256-modp2048")
	respSA.Proposals[0].SPI = []byte{0x11, 0x22, 0x33, 0x44}
	selectors := buildTrafficSelectorsForIPStack("ipv4")
	respBytes, err := s.buildEncryptedResponsePacket(ikev2.ExchangeCREATE_CHILD, req.MessageID, []ikev2.Payload{
		respSA,
		&ikev2.EncryptedPayloadNonce{Data: respNonce},
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSi, Selectors: selectors},
		&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSr, Selectors: selectors},
	})
	if err != nil {
		t.Fatalf("build response: %v", err)
	}
	if err := s.handleCreateChildSAResp(respBytes, req); err != nil {
		t.Fatalf("handleCreateChildSAResp: %v", err)
	}
	if s.childSPIi != req.ChildSPIi || s.childSPIr != 0x11223344 {
		t.Fatalf("child SPIs = %#x/%#x, want %#x/%#x", s.childSPIi, s.childSPIr, req.ChildSPIi, uint32(0x11223344))
	}
	if s.childSAOut == nil || s.childSAOut.SPI != 0x11223344 || s.childSAIn == nil || s.childSAIn.SPI != req.ChildSPIi {
		t.Fatalf("Child SAs after rekey out=%#v in=%#v", s.childSAOut, s.childSAIn)
	}
	seed := append(append([]byte{}, req.Nonce...), respNonce...)
	keymat, err := ikev2.PrfPlus(s.prf, s.keys.SKD, seed, 128)
	if err != nil {
		t.Fatalf("PrfPlus rekey: %v", err)
	}
	if !bytes.Equal(s.childSAOut.EncryptionKey, keymat[0:32]) ||
		!bytes.Equal(s.childSAOut.IntegrityKey, keymat[32:64]) ||
		!bytes.Equal(s.childSAIn.EncryptionKey, keymat[64:96]) ||
		!bytes.Equal(s.childSAIn.IntegrityKey, keymat[96:128]) {
		t.Fatal("rekeyed Child SA KEYMAT split mismatch")
	}
	if s.lastRekeyTime.IsZero() {
		t.Fatal("lastRekeyTime not updated")
	}
}

func TestRekeyChildSAUsesSocketManager(t *testing.T) {
	s := newChildSADataPlaneTestSession(t)
	oldChildSPIr := s.childSPIr
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	serverErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			serverErr <- err
			return
		}
		n, addr, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		reqData := clone(buf[:n])
		decoded, err := s.decryptEncryptedPacketFrom(reqData, true)
		if err != nil {
			serverErr <- err
			return
		}
		if decoded.Packet.Header.ExchangeType != ikev2.ExchangeCREATE_CHILD {
			serverErr <- errors.New("unexpected CREATE_CHILD_SA request exchange")
			return
		}
		respSA := ikev2.CreateMultiProposalESP("aes256-sha256-prfsha256-modp2048")
		respSA.Proposals[0].SPI = []byte{0xde, 0xad, 0xbe, 0xef}
		selectors := buildTrafficSelectorsForIPStack("ipv4")
		respBytes, err := s.buildEncryptedResponsePacket(ikev2.ExchangeCREATE_CHILD, decoded.Packet.Header.MessageID, []ikev2.Payload{
			respSA,
			&ikev2.EncryptedPayloadNonce{Data: bytes.Repeat([]byte{0x77}, 32)},
			&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSi, Selectors: selectors},
			&ikev2.EncryptedPayloadTS{PayloadType: ikev2.PayloadTSr, Selectors: selectors},
		})
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := serverConn.WriteToUDP(respBytes, addr); err != nil {
			serverErr <- err
			return
		}
		n, _, err = serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		deleteDecoded, err := s.decryptEncryptedPacketFrom(clone(buf[:n]), true)
		if err != nil {
			serverErr <- err
			return
		}
		if deleteDecoded.Packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL || len(deleteDecoded.Packet.Payloads) != 1 {
			serverErr <- errors.New("unexpected delete packet")
			return
		}
		del, ok := deleteDecoded.Packet.Payloads[0].(*ikev2.EncryptedPayloadDelete)
		if !ok || del.ProtocolID != ikev2.ProtocolESP || len(del.SPIs) != 1 || !bytes.Equal(del.SPIs[0], uint32Bytes(oldChildSPIr)) {
			serverErr <- errors.New("unexpected delete payload")
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.RekeyChildSA(ctx); err != nil {
		t.Fatalf("RekeyChildSA: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
	if s.childSPIr != 0xdeadbeef || s.childSPIr == oldChildSPIr {
		t.Fatalf("child responder SPI after socket rekey = %#x, old %#x", s.childSPIr, oldChildSPIr)
	}
}
