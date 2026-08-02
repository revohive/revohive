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

type ikeSARekeyRequest struct {
	Packet    []byte
	MessageID uint32
	OldSPIi   uint64
	OldSPIr   uint64
	NewSPIi   uint64
	OldSKD    []byte
	Nonce     []byte
	DH        *ikev2.DiffieHellman
}

type ikeSARekeyResult struct {
	NewSPIr uint64
	Nonce   []byte
	Keys    *ikev2.IKESAKeys
	DH      *ikev2.DiffieHellman
}

const firstRekeyedIKESARequestMessageID uint32 = 0

func (s *Session) RekeyIKESA(ctxs ...context.Context) error {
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
	if !s.lastIKERekeyTime.IsZero() && time.Since(s.lastIKERekeyTime) < 30*time.Second {
		return nil
	}
	socket, err := s.requireSocket()
	if err != nil {
		return err
	}
	req, err := s.buildIKESARekeyPacket()
	if err != nil {
		return err
	}
	defer ikev2.Wipe(req.OldSKD)
	startedAt := time.Now()
	s.logger.Info("IKE SA rekey 开始",
		s.swuLogFields(
			zap.Uint32("message_id", req.MessageID),
			zap.Uint64("old_spi_i", req.OldSPIi),
			zap.Uint64("old_spi_r", req.OldSPIr),
			zap.Uint64("new_spi_i", req.NewSPIi),
		)...,
	)
	// Enqueue + await: retransmission and serialization handled by TaskManager.
	reply, err := s.awaitReply(ctx, req.MessageID, [][]byte{req.Packet})
	if err != nil {
		return err
	}
	result, err := s.parseIKESARekeyResp(reply[0], req)
	if err != nil {
		return err
	}
	defer wipeIKESAKeys(result.Keys)
	validationMessageID, err := s.validateRekeyedIKESA(ctx, req, result)
	if err != nil {
		cleanupErr := s.sendDeleteForRekeyCandidate(req, result)
		s.logger.Warn("IKE SA rekey 候选 SA 验证失败，保留旧 SA",
			s.swuLogFields(
				zap.Uint64("old_spi_i", req.OldSPIi),
				zap.Uint64("old_spi_r", req.OldSPIr),
				zap.Uint64("new_spi_i", req.NewSPIi),
				zap.Uint64("new_spi_r", result.NewSPIr),
				zap.Uint32("validation_message_id", firstRekeyedIKESARequestMessageID),
				zap.Error(err),
				zap.NamedError("candidate_delete_error", cleanupErr),
			)...,
		)
		return fmt.Errorf("validate rekeyed IKE SA: %w", err)
	}

	// Build the old-SA Delete while the old state is still active, but send it
	// only after the candidate has been committed. This keeps the old SA usable
	// throughout candidate validation and eliminates the break-before-make gap.
	deleteMessageID := s.nextIKEMessageID()
	deletePacket, err := s.buildEncryptedPacket(ikev2.ExchangeINFORMATIONAL, deleteMessageID, []ikev2.Payload{
		&ikev2.EncryptedPayloadDelete{ProtocolID: ikev2.ProtocolIKE},
	})
	if err != nil {
		_ = s.sendDeleteForRekeyCandidate(req, result)
		return fmt.Errorf("build old IKE SA delete: %w", err)
	}
	if err := s.commitRekeyedIKESA(req, result); err != nil {
		_ = s.sendDeleteForRekeyCandidate(req, result)
		return err
	}
	if err := socket.SendIKE(deletePacket); err != nil {
		s.logger.Warn("旧 IKE SA 删除请求发送失败",
			s.swuLogFields(
				zap.Uint64("old_spi_i", req.OldSPIi),
				zap.Uint64("old_spi_r", req.OldSPIr),
				zap.Uint32("delete_message_id", deleteMessageID),
				zap.Error(err),
			)...,
		)
	}
	s.logger.Info("IKE SA rekey 成功",
		s.swuLogFields(
			zap.Uint32("message_id", req.MessageID),
			zap.Uint32("validation_message_id", validationMessageID),
			zap.Uint32("delete_message_id", deleteMessageID),
			zap.Uint64("old_spi_i", req.OldSPIi),
			zap.Uint64("old_spi_r", req.OldSPIr),
			zap.Uint64("new_spi_i", req.NewSPIi),
			zap.Uint64("new_spi_r", result.NewSPIr),
			zap.Duration("elapsed", time.Since(startedAt)),
		)...,
	)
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
	nonce, err := ikev2.RandomBytes(32)
	if err != nil {
		return nil, fmt.Errorf("generate IKE SA rekey nonce: %w", err)
	}
	dh, err := ikev2.NewDiffieHellman(group)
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
		OldSPIi:   oldSPIi,
		OldSPIr:   oldSPIr,
		NewSPIi:   newSPIi,
		OldSKD:    oldSKD,
		Nonce:     nonce,
		DH:        dh,
	}, nil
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
	keys, err := s.generateIKESARekeyKeys(req.OldSKD, shared, req.Nonce, nonce.Data, req.NewSPIi, newSPIr)
	if err != nil {
		return nil, err
	}
	return &ikeSARekeyResult{
		NewSPIr: newSPIr,
		Nonce:   clone(nonce.Data),
		Keys:    keys,
		DH:      req.DH,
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
	defer ikev2.Wipe(skeyseed)

	keySeed := make([]byte, 0, len(ni)+len(nr)+16)
	keySeed = append(keySeed, ni...)
	keySeed = append(keySeed, nr...)
	var spiBytes [16]byte
	binary.BigEndian.PutUint64(spiBytes[0:8], spii)
	binary.BigEndian.PutUint64(spiBytes[8:16], spir)
	keySeed = append(keySeed, spiBytes[:]...)

	totalLen := 3*prfKeyLen + 2*integKeyLen + 2*encKeyLen
	keymat, err := ikev2.PrfPlus(prf, skeyseed, keySeed, totalLen)
	if err != nil {
		return nil, err
	}
	defer ikev2.Wipe(keymat)
	return splitIKESAKeys(keymat, prfKeyLen, integKeyLen, encKeyLen)
}

func (s *Session) validateRekeyedIKESA(ctx context.Context, req *ikeSARekeyRequest, result *ikeSARekeyResult) (uint32, error) {
	if s == nil {
		return 0, ErrNotImplemented
	}
	if req == nil || result == nil || result.Keys == nil {
		return 0, errors.New("IKE SA rekey candidate unavailable")
	}
	state := ikeSAEncryptionState{SPIi: req.NewSPIi, SPIr: result.NewSPIr, Keys: result.Keys}
	packet, err := buildEncryptedPayloadPacketForState(
		state,
		ikev2.ExchangeINFORMATIONAL,
		firstRekeyedIKESARequestMessageID,
		ikev2.PayloadSK,
		0,
		0,
		true,
		ikev2.FlagInitiator,
		nil,
	)
	if err != nil {
		return 0, err
	}
	reply, err := s.awaitReply(ctx, firstRekeyedIKESARequestMessageID, [][]byte{packet})
	if err != nil {
		return 0, err
	}
	if len(reply) != 1 {
		return 0, fmt.Errorf("IKE SA rekey validation returned %d fragments", len(reply))
	}
	header, err := ikev2.DecodeHeader(reply[0])
	if err != nil {
		return 0, err
	}
	if header.SPIi != state.SPIi || header.SPIr != state.SPIr {
		return 0, errors.New("IKE SA rekey validation SPI mismatch")
	}
	if header.MessageID != firstRekeyedIKESARequestMessageID ||
		header.ExchangeType != ikev2.ExchangeINFORMATIONAL ||
		header.Flags&ikev2.FlagResponse == 0 {
		return 0, errors.New("unexpected IKE SA rekey validation response")
	}
	if header.NextPayload != ikev2.PayloadSK && header.NextPayload != ikev2.PayloadSKF {
		return 0, errors.New("IKE SA rekey validation response is not integrity protected")
	}
	decoded, err := decryptEncryptedPacketFromState(reply[0], false, state)
	if err != nil {
		return 0, fmt.Errorf("authenticate IKE SA rekey validation response: %w", err)
	}
	if decoded.FragmentTotal > 1 {
		return 0, errors.New("fragmented empty IKE SA rekey validation response")
	}
	return firstRekeyedIKESARequestMessageID, nil
}

func (s *Session) sendDeleteForRekeyCandidate(req *ikeSARekeyRequest, result *ikeSARekeyResult) error {
	if s == nil || req == nil || result == nil || result.Keys == nil {
		return nil
	}
	state := ikeSAEncryptionState{SPIi: req.NewSPIi, SPIr: result.NewSPIr, Keys: result.Keys}
	packet, err := buildEncryptedPayloadPacketForState(
		state,
		ikev2.ExchangeINFORMATIONAL,
		firstRekeyedIKESARequestMessageID+1,
		ikev2.PayloadSK,
		0,
		0,
		true,
		ikev2.FlagInitiator,
		[]ikev2.Payload{&ikev2.EncryptedPayloadDelete{ProtocolID: ikev2.ProtocolIKE}},
	)
	if err != nil {
		return err
	}
	socket, err := s.requireSocket()
	if err != nil {
		return err
	}
	return socket.SendIKE(packet)
}

func (s *Session) commitRekeyedIKESA(req *ikeSARekeyRequest, result *ikeSARekeyResult) error {
	if s == nil {
		return ErrNotImplemented
	}
	if req == nil || result == nil || result.Keys == nil {
		return errors.New("IKE SA rekey candidate unavailable")
	}
	s.mu.Lock()
	if s.spii != req.OldSPIi || s.spir != req.OldSPIr {
		s.mu.Unlock()
		return errors.New("active IKE SA changed before rekey commit")
	}
	oldKeys := s.keys
	s.spii = req.NewSPIi
	s.spir = result.NewSPIr
	s.keys = cloneIKESAKeys(result.Keys)
	s.dh = result.DH
	s.ni = clone(req.Nonce)
	s.nr = clone(result.Nonce)
	// A rekeyed IKE SA has its own message-ID space. Message ID 0 was consumed
	// by validateRekeyedIKESA, so the next request starts at 1.
	s.nextMessageID = firstRekeyedIKESARequestMessageID + 1
	s.lastIKERekeyTime = time.Now()
	s.mu.Unlock()
	wipeIKESAKeys(oldKeys)
	return nil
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
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			err := s.RekeyIKESA(ctx)
			if err == nil {
				failures = 0
				timer.Reset(childRekeyDelay(interval))
				continue
			}
			if ctx.Err() != nil {
				return
			}
			failures++
			s.logger.Warn("IKE SA rekey 失败",
				s.swuLogFields(zap.Int("consecutive_failures", failures), zap.Error(err))...,
			)
			if failures >= maxRekeyFailures {
				s.logger.Warn("IKE SA rekey 无法收敛，触发完整 IKE 重认证",
					s.swuLogFields(zap.Int("consecutive_failures", failures))...,
				)
				s.Reauthenticate()
				return
			}
			timer.Reset(rekeyFailureRetryDelay)
		}
	}
}
