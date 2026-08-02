package ims

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
)

func (s *Service) businessTransactionContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	if s == nil || s.businessCtx == nil {
		return ctx, cancel
	}
	stop := context.AfterFunc(s.businessCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func (s *Service) GetSMSDeliveryStatus(messageID string) (*messaging.DeliveryStatus, error) {
	if s == nil || s.store == nil {
		return nil, messaging.ErrDeliveryNotFound
	}
	return s.store.GetSMSDeliveryStatus(messageID)
}

func isPositiveSIPCode(code int) bool {
	return code >= 200 && code < 300
}

func newMessageID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "sms-" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("sms-%d", time.Now().UnixNano())
}

func newRPMR() (byte, error) {
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

func newContactUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%08x-0000-4000-8000-%012x", uint32(time.Now().UnixNano()), uint64(time.Now().UnixNano())&0xffffffffffff)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	raw := hex.EncodeToString(b[:])
	return raw[:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:]
}
