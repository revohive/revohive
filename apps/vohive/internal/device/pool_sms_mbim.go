package device

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/iniwex5/vohive/internal/backend"
	"github.com/iniwex5/vohive/pkg/logger"
	"github.com/iniwex5/vowifi-go/smscodec"
)

func decodeMBIMDeliverPDUHex(pduHex string) (smscodec.DeliverMessage, error) {
	raw, err := hex.DecodeString(pduHex)
	if err != nil {
		return smscodec.DeliverMessage{}, fmt.Errorf("pdu hex 解析失败: %w", err)
	}
	if len(raw) < 1 {
		return smscodec.DeliverMessage{}, fmt.Errorf("pdu 为空")
	}
	scLen := int(raw[0])
	off := 1 + scLen
	if off > len(raw) {
		return smscodec.DeliverMessage{}, fmt.Errorf("SMSC 长度越界: scLen=%d len=%d", scLen, len(raw))
	}
	message, err := smscodec.DecodeDeliverTPDU(raw[off:])
	if err != nil {
		return smscodec.DeliverMessage{}, fmt.Errorf("DELIVER 解码失败: %w", err)
	}
	return message, nil
}

func (w *Worker) handleNewSMSMBIM(reason string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	w.drainMBIMInbox(ctx, reason)
}

func (w *Worker) drainMBIMInbox(ctx context.Context, reason string) {
	lister, ok := w.Backend.(interface {
		ListSMS(context.Context) ([]backend.SMSSummary, error)
		ReadSMS(context.Context, int) (*backend.SMS, error)
		DeleteSMS(context.Context, int) error
	})
	if !ok {
		return
	}

	summaries, err := lister.ListSMS(ctx)
	if err != nil {
		logger.Warn(fmt.Sprintf("[%s] MBIM 列举短信失败", w.ID), "reason", reason, "err", err)
		return
	}
	for _, summary := range summaries {
		msg, err := lister.ReadSMS(ctx, summary.Index)
		if err != nil || msg == nil {
			logger.Warn(fmt.Sprintf("[%s] MBIM 读取短信失败", w.ID), "index", summary.Index, "err", err)
			continue
		}
		message, err := decodeMBIMDeliverPDUHex(msg.Content)
		if err != nil {
			logger.Warn(fmt.Sprintf("[%s] MBIM 短信解码失败", w.ID), "index", summary.Index, "err", err)
			continue
		}
		if message.Concat.IsConcat {
			logger.Debug(fmt.Sprintf("[%s] 收到 MBIM 短信分片", w.ID), "ref", message.Concat.Ref, "seq", message.Concat.Seq, "total", message.Concat.Total)
		}
		if complete, full := w.reassembler.Add(message.Sender, message.Concat, message.Content); complete {
			message.Content = full
			message.Concat = smscodec.ConcatInfo{}
			if message.Timestamp.IsZero() {
				message.Timestamp = time.Now()
			}
			w.processSMS(message)
		}
		if err := lister.DeleteSMS(ctx, summary.Index); err != nil {
			logger.Debug(fmt.Sprintf("[%s] MBIM 删除已读短信失败", w.ID), "index", summary.Index, "err", err)
		}
	}
}
