package swu

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
)

func TestDPDProbeSendsEncryptedInformational(t *testing.T) {
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	serverErr := make(chan error, 1)
	go func() {
		if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			serverErr <- err
			return
		}
		buf := make([]byte, 4096)
		n, addr, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		data := clone(buf[:n])
		if len(data) >= 4 && bytes.Equal(data[:4], []byte{0, 0, 0, 0}) {
			data = data[4:]
		}
		header, err := ikev2.DecodeHeader(data)
		if err != nil {
			serverErr <- err
			return
		}
		if header.ExchangeType != ikev2.ExchangeINFORMATIONAL || header.NextPayload != ikev2.PayloadSK || header.Flags != ikev2.FlagInitiator {
			serverErr <- fmt.Errorf("unexpected DPD header: %+v", header)
			return
		}
		decoded, err := s.decryptEncryptedPacketFrom(data, true)
		if err != nil {
			serverErr <- err
			return
		}
		if decoded.FirstPayload != ikev2.PayloadNone || len(decoded.Packet.Payloads) != 0 {
			serverErr <- fmt.Errorf("DPD payloads = first %d count %d", decoded.FirstPayload, len(decoded.Packet.Payloads))
			return
		}
		// DPDProbe now awaits an ack; reply with an empty INFORMATIONAL response
		// carrying the request's message ID so the dispatcher routes it back.
		resp, err := s.buildEncryptedResponsePacket(ikev2.ExchangeINFORMATIONAL, header.MessageID, nil)
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := serverConn.WriteToUDP(resp, addr); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.DPDProbe(ctx); err != nil {
		t.Fatalf("DPDProbe: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestDPDProbeWaitsForIKEMaintenance(t *testing.T) {
	s := newEncryptedPacketTestSession()
	s.ikeMaintenanceMu.Lock()
	locked := true
	defer func() {
		if locked {
			s.ikeMaintenanceMu.Unlock()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		errCh <- s.DPDProbe(ctx)
	}()
	<-started
	select {
	case err := <-errCh:
		t.Fatalf("DPDProbe returned before IKE maintenance completed: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	cancel()
	s.ikeMaintenanceMu.Unlock()
	locked = false
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DPDProbe error = %v, want context canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("DPDProbe did not leave the maintenance queue after cancellation")
	}
}

func TestDPDProbeRejectsUnauthenticatedResponse(t *testing.T) {
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	serverErr := make(chan error, 1)
	go func() {
		if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			serverErr <- err
			return
		}
		buf := make([]byte, 4096)
		n, addr, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			serverErr <- err
			return
		}
		data := clone(buf[:n])
		if len(data) >= 4 && bytes.Equal(data[:4], []byte{0, 0, 0, 0}) {
			data = data[4:]
		}
		header, err := ikev2.DecodeHeader(data)
		if err != nil {
			serverErr <- err
			return
		}
		response := (&ikev2.IKEHeader{
			SPIi:         header.SPIi,
			SPIr:         header.SPIr,
			NextPayload:  ikev2.PayloadNone,
			Version:      ikev2.VersionIKEv2,
			ExchangeType: ikev2.ExchangeINFORMATIONAL,
			Flags:        ikev2.FlagResponse,
			MessageID:    header.MessageID,
			Length:       28,
		}).Encode()
		_, err = serverConn.WriteToUDP(response, addr)
		serverErr <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.DPDProbe(ctx); err == nil {
		t.Fatal("DPDProbe accepted an unauthenticated response")
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestStartDPDTicksUntilClose(t *testing.T) {
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachIKETransportToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.startDPD(ctx, 10*time.Millisecond); err != nil {
		t.Fatalf("startDPD: %v", err)
	}
	data := readUDPDatagram(t, serverConn)
	header, err := ikev2.DecodeHeader(data)
	if err != nil {
		t.Fatalf("DecodeHeader: %v", err)
	}
	if header.ExchangeType != ikev2.ExchangeINFORMATIONAL {
		t.Fatalf("DPD timer exchange = %d", header.ExchangeType)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestSendNATKeepaliveUsesSocketManager(t *testing.T) {
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachSocketManagerToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	if err := s.SendNATKeepalive(); err != nil {
		t.Fatalf("SendNATKeepalive: %v", err)
	}
	data := readUDPDatagram(t, serverConn)
	if !bytes.Equal(data, []byte{swutransport.NATKeepaliveByte}) {
		t.Fatalf("NAT keepalive datagram = %x", data)
	}
}

func TestStartNATKeepaliveTicksUntilClose(t *testing.T) {
	s := newEncryptedPacketTestSession()
	socket, serverConn := attachSocketManagerToTestServer(t, s)
	defer socket.Stop()
	defer serverConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.startNATKeepalive(ctx, 10*time.Millisecond); err != nil {
		t.Fatalf("startNATKeepalive: %v", err)
	}
	data := readUDPDatagram(t, serverConn)
	if !bytes.Equal(data, []byte{swutransport.NATKeepaliveByte}) {
		t.Fatalf("NAT keepalive timer datagram = %x", data)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
