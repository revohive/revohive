package swu

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/iniwex5/vowifi-go/internal/ikev2"
	"go.uber.org/zap"
	"time"
)

type createChildSARekeyRequest struct {
	Packet       []byte
	MessageID    uint32
	ChildSPIi    uint32
	OldChildSPIr uint32
	Nonce        []byte
	DH           *ikev2.DiffieHellman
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
	s.ikeMaintenanceMu.Lock()
	defer s.ikeMaintenanceMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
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
	startedAt := time.Now()
	s.logger.Info("Child SA rekey 开始",
		s.swuLogFields(
			zap.Uint32("message_id", req.MessageID),
			zap.Uint32("old_spi_r", req.OldChildSPIr),
			zap.Uint32("new_spi_i", req.ChildSPIi),
		)...,
	)
	// Enqueue the pre-built request (its message ID was assigned by the builder)
	// and wait for the dispatcher-routed response. ikeMaintenanceMu serializes
	// lifecycle exchanges while TaskManager retransmits and routes by message ID.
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
	s.mu.RLock()
	newSPIr := s.childSPIr
	s.mu.RUnlock()
	s.logger.Info("Child SA rekey 成功",
		s.swuLogFields(
			zap.Uint32("message_id", req.MessageID),
			zap.Uint32("old_spi_r", req.OldChildSPIr),
			zap.Uint32("new_spi_i", req.ChildSPIi),
			zap.Uint32("new_spi_r", newSPIr),
			zap.Duration("elapsed", time.Since(startedAt)),
		)...,
	)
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
	nonce, err := ikev2.RandomBytes(32)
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
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			err := s.RekeyChildSA(ctx)
			if err == nil {
				failures = 0
				timer.Reset(childRekeyDelay(interval))
				continue
			}
			if ctx.Err() != nil {
				return
			}
			failures++
			s.logger.Warn("Child SA rekey 失败",
				s.swuLogFields(zap.Int("consecutive_failures", failures), zap.Error(err))...,
			)
			var reject *createChildSARejectError
			if (errors.As(err, &reject) && reject.NotifyType == ikev2.NotifyChildSANotFound) || failures >= maxRekeyFailures {
				s.logger.Warn("Child SA rekey 无法收敛，触发完整 IKE 重认证",
					s.swuLogFields(zap.Int("consecutive_failures", failures))...,
				)
				s.Reauthenticate()
				return
			}
			timer.Reset(rekeyFailureRetryDelay)
		}
	}
}
