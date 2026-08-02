package swu

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"testing"
	"time"
)

func TestBuildIKESARekeyPacket(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	req, err := s.buildIKESARekeyPacket()
	if err != nil {
		t.Fatalf("buildIKESARekeyPacket: %v", err)
	}
	if req.MessageID == 0 || req.NewSPIi == 0 || req.NewSPIi == s.spii || req.OldSPIi != s.spii || req.OldSPIr != s.spir || len(req.OldSKD) == 0 || len(req.Nonce) != 32 || req.DH == nil {
		t.Fatalf("unexpected request state: %#v current SPIi %#x", req, s.spii)
	}
	decoded, err := s.decryptEncryptedPacketFrom(req.Packet, true)
	if err != nil {
		t.Fatalf("decrypt IKE SA rekey request: %v", err)
	}
	if decoded.Packet.Header.ExchangeType != ikev2.ExchangeCREATE_CHILD {
		t.Fatalf("exchange = %d, want CREATE_CHILD", decoded.Packet.Header.ExchangeType)
	}
	if len(decoded.Packet.Payloads) != 3 {
		t.Fatalf("payload count = %d, want SA/Nonce/KE", len(decoded.Packet.Payloads))
	}
	sa, ok := decoded.Packet.Payloads[0].(*ikev2.EncryptedPayloadSA)
	if !ok || len(sa.Proposals) == 0 || sa.Proposals[0].ProtocolID != ikev2.ProtocolIKE ||
		len(sa.Proposals[0].SPI) != 8 || binary.BigEndian.Uint64(sa.Proposals[0].SPI) != req.NewSPIi {
		t.Fatalf("SA payload = %#v req SPI %#x", decoded.Packet.Payloads[0], req.NewSPIi)
	}
	nonce, ok := decoded.Packet.Payloads[1].(*ikev2.EncryptedPayloadNonce)
	if !ok || !bytes.Equal(nonce.Data, req.Nonce) {
		t.Fatalf("Nonce payload = %#v", decoded.Packet.Payloads[1])
	}
	ke, ok := decoded.Packet.Payloads[2].(*ikev2.EncryptedPayloadKE)
	if !ok || ke.Group != ikev2.DH_MODP2048 || len(ke.Data) != 256 {
		t.Fatalf("KE payload = %#v", decoded.Packet.Payloads[2])
	}
}

func TestCommitRekeyedIKESAInstallsCandidateAfterValidation(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	req, err := s.buildIKESARekeyPacket()
	if err != nil {
		t.Fatalf("buildIKESARekeyPacket: %v", err)
	}
	responderDH, shared := responderDHForRekeyRequest(t, req)
	respNonce := bytes.Repeat([]byte{0x88}, 32)
	respSPIr := uint64(0x8877665544332211)
	respSA := mustIKE(t, "aes256-sha256-prfsha256-modp2048")
	respSA.Proposals[0].SPI = uint64Bytes(respSPIr)
	expectedKeys, err := s.generateIKESARekeyKeys(req.OldSKD, shared, req.Nonce, respNonce, req.NewSPIi, respSPIr)
	if err != nil {
		t.Fatalf("generate expected keys: %v", err)
	}
	respBytes, err := s.buildEncryptedResponsePacket(ikev2.ExchangeCREATE_CHILD, req.MessageID, []ikev2.Payload{
		respSA,
		&ikev2.EncryptedPayloadNonce{Data: respNonce},
		&ikev2.EncryptedPayloadKE{Group: req.DH.Group, Data: responderDH.PublicKeyBytes()},
	})
	if err != nil {
		t.Fatalf("build response: %v", err)
	}
	result, err := s.parseIKESARekeyResp(respBytes, req)
	if err != nil {
		t.Fatalf("parseIKESARekeyResp: %v", err)
	}
	defer wipeIKESAKeys(result.Keys)
	if err := s.commitRekeyedIKESA(req, result); err != nil {
		t.Fatalf("commitRekeyedIKESA: %v", err)
	}
	if s.spii != req.NewSPIi || s.spir != respSPIr {
		t.Fatalf("IKE SPIs = %#x/%#x, want %#x/%#x", s.spii, s.spir, req.NewSPIi, respSPIr)
	}
	if !bytes.Equal(s.ni, req.Nonce) || !bytes.Equal(s.nr, respNonce) {
		t.Fatal("IKE SA rekey nonces not installed")
	}
	if s.keys == nil || !bytes.Equal(s.keys.SKD, expectedKeys.SKD) || !bytes.Equal(s.keys.SKEi, expectedKeys.SKEi) ||
		!bytes.Equal(s.keys.SKPr, expectedKeys.SKPr) {
		t.Fatalf("rekeyed IKE keys mismatch: got %#v want %#v", s.keys, expectedKeys)
	}
	if s.lastIKERekeyTime.IsZero() {
		t.Fatal("lastIKERekeyTime not updated")
	}
	if s.nextMessageID != 1 {
		t.Fatalf("next message ID after validated candidate = %d, want 1", s.nextMessageID)
	}
}

func TestRekeyIKESAUsesSocketManager(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	oldSPIi, oldSPIr := s.spii, s.spir
	oldKeys := cloneIKESAKeys(s.keys)
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	oldPeer := newIKEAuthFinalTestSession()
	oldPeer.spii = oldSPIi
	oldPeer.spir = oldSPIr
	wipeIKESAKeys(oldPeer.keys)
	oldPeer.keys = cloneIKESAKeys(oldKeys)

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
		peer, err := buildIKESARekeyTestPeer(oldPeer, clone(buf[:n]), 0x0102030405060708, 0x99)
		if err != nil {
			serverErr <- err
			return
		}
		defer wipeIKESAKeys(peer.Candidate.Keys)
		if peer.RequestMessageID != 2 {
			serverErr <- fmt.Errorf("IKE SA rekey request message ID = %d, want 2", peer.RequestMessageID)
			return
		}
		if _, err := serverConn.WriteToUDP(peer.Response, addr); err != nil {
			serverErr <- err
			return
		}

		// The new IKE SA must prove itself with its own first request (message ID
		// zero) before the client deletes the old SA.
		n, addr, err = serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		validation, err := decryptEncryptedPacketFromState(clone(buf[:n]), true, peer.Candidate)
		if err != nil {
			serverErr <- err
			return
		}
		if validation.Packet.Header.MessageID != 0 ||
			validation.Packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL ||
			len(validation.Packet.Payloads) != 0 {
			serverErr <- fmt.Errorf("unexpected candidate validation: %+v", validation.Packet.Header)
			return
		}
		validationResp, err := buildEncryptedPayloadPacketForState(
			peer.Candidate, ikev2.ExchangeINFORMATIONAL, 0, ikev2.PayloadSK,
			0, 0, false, ikev2.FlagResponse, nil,
		)
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := serverConn.WriteToUDP(validationResp, addr); err != nil {
			serverErr <- err
			return
		}

		// Only after the candidate response was authenticated may the old-SA
		// Delete be emitted.
		n, _, err = serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		deleteDecoded, err := oldPeer.decryptEncryptedPacketFrom(clone(buf[:n]), true)
		if err != nil {
			serverErr <- err
			return
		}
		if deleteDecoded.Packet.Header.MessageID != 3 ||
			deleteDecoded.Packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL ||
			len(deleteDecoded.Packet.Payloads) != 1 {
			serverErr <- errors.New("unexpected IKE SA delete packet")
			return
		}
		del, ok := deleteDecoded.Packet.Payloads[0].(*ikev2.EncryptedPayloadDelete)
		if !ok || del.ProtocolID != ikev2.ProtocolIKE || len(del.SPIs) != 0 {
			serverErr <- errors.New("unexpected IKE SA delete payload")
			return
		}

		n, addr, err = serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		dpdDecoded, err := decryptEncryptedPacketFromState(clone(buf[:n]), true, peer.Candidate)
		if err != nil {
			serverErr <- fmt.Errorf("decrypt DPD on rekeyed IKE SA: %w", err)
			return
		}
		if dpdDecoded.Packet.Header.MessageID != 1 ||
			dpdDecoded.Packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL ||
			len(dpdDecoded.Packet.Payloads) != 0 {
			serverErr <- errors.New("unexpected DPD on rekeyed IKE SA")
			return
		}
		dpdResp, err := buildEncryptedPayloadPacketForState(
			peer.Candidate, ikev2.ExchangeINFORMATIONAL, 1, ikev2.PayloadSK,
			0, 0, false, ikev2.FlagResponse, nil,
		)
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := serverConn.WriteToUDP(dpdResp, addr); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.RekeyIKESA(ctx); err != nil {
		t.Fatalf("RekeyIKESA: %v", err)
	}
	if s.spii == oldSPIi || s.spir == oldSPIr || s.spir != 0x0102030405060708 {
		t.Fatalf("IKE SPIs after socket rekey = %#x/%#x old %#x/%#x", s.spii, s.spir, oldSPIi, oldSPIr)
	}
	if err := s.DPDProbe(ctx); err != nil {
		t.Fatalf("DPDProbe after IKE SA rekey: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestRekeyIKESAValidationFailureKeepsOldSAUsable(t *testing.T) {
	s := newIKEAuthFinalTestSession()
	s.cfg.RetryConfig = RetryConfig{MaxRetries: 1, InitialTimeout: 20 * time.Millisecond, BackoffFactor: 1}
	s.cfg.RetransmitTick = 5 * time.Millisecond
	oldSPIi, oldSPIr := s.spii, s.spir
	oldKeys := cloneIKESAKeys(s.keys)
	sessionDown := make(chan struct{}, 1)
	s.onSessionDown = func() {
		select {
		case sessionDown <- struct{}{}:
		default:
		}
	}
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	oldPeer := newIKEAuthFinalTestSession()
	oldPeer.spii = oldSPIi
	oldPeer.spir = oldSPIr
	wipeIKESAKeys(oldPeer.keys)
	oldPeer.keys = cloneIKESAKeys(oldKeys)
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
		peer, err := buildIKESARekeyTestPeer(oldPeer, clone(buf[:n]), 0x1020304050607080, 0xaa)
		if err != nil {
			serverErr <- err
			return
		}
		defer wipeIKESAKeys(peer.Candidate.Keys)
		if _, err := serverConn.WriteToUDP(peer.Response, addr); err != nil {
			serverErr <- err
			return
		}

		validationSeen := false
		for {
			n, addr, err = serverConn.ReadFromUDP(buf)
			if err != nil {
				serverErr <- err
				return
			}
			header, err := ikev2.DecodeHeader(buf[:n])
			if err != nil {
				serverErr <- err
				return
			}
			switch {
			case header.SPIi == peer.Candidate.SPIi && header.SPIr == peer.Candidate.SPIr:
				candidatePacket, err := decryptEncryptedPacketFromState(clone(buf[:n]), true, peer.Candidate)
				if err != nil {
					serverErr <- err
					return
				}
				if candidatePacket.Packet.Header.MessageID == 0 {
					validationSeen = true
				}
				// Deliberately do not answer candidate message ID 0. The client may
				// subsequently send a best-effort candidate Delete at message ID 1.
			case header.SPIi == oldSPIi && header.SPIr == oldSPIr:
				if !validationSeen {
					serverErr <- errors.New("old SA request arrived before candidate validation")
					return
				}
				dpd, err := oldPeer.decryptEncryptedPacketFrom(clone(buf[:n]), true)
				if err != nil {
					serverErr <- err
					return
				}
				if dpd.Packet.Header.MessageID != 3 ||
					dpd.Packet.Header.ExchangeType != ikev2.ExchangeINFORMATIONAL ||
					len(dpd.Packet.Payloads) != 0 {
					serverErr <- fmt.Errorf("unexpected old-SA DPD after rollback: %+v", dpd.Packet.Header)
					return
				}
				resp, err := oldPeer.buildEncryptedResponsePacket(ikev2.ExchangeINFORMATIONAL, dpd.Packet.Header.MessageID, nil)
				if err != nil {
					serverErr <- err
					return
				}
				if _, err := serverConn.WriteToUDP(resp, addr); err != nil {
					serverErr <- err
					return
				}
				serverErr <- nil
				return
			default:
				serverErr <- fmt.Errorf("unexpected IKE SPIs %#x/%#x", header.SPIi, header.SPIr)
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := s.RekeyIKESA(ctx)
	if !errors.Is(err, ErrRetransmissionExhausted) {
		t.Fatalf("RekeyIKESA error = %v, want retransmission exhaustion", err)
	}
	if s.spii != oldSPIi || s.spir != oldSPIr || !bytes.Equal(s.keys.SKD, oldKeys.SKD) {
		t.Fatal("failed candidate replaced or damaged the active old IKE SA")
	}
	if s.nextMessageID != 3 {
		t.Fatalf("old SA next message ID = %d, want 3", s.nextMessageID)
	}
	if err := s.DPDProbe(ctx); err != nil {
		t.Fatalf("old-SA DPD after candidate failure: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
	select {
	case <-sessionDown:
		t.Fatal("candidate validation failure signalled the established session down")
	default:
	}
}
