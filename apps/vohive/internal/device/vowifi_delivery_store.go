package device

import (
	"errors"

	"github.com/iniwex5/vohive/internal/db"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"gorm.io/gorm"
)

type vowifiDeliveryStore struct{}

func (vowifiDeliveryStore) CreateSMSDelivery(draft messaging.DeliveryDraft) error {
	parts := make([]db.SMSDeliveryPart, 0, len(draft.Parts))
	for _, part := range draft.Parts {
		parts = append(parts, db.SMSDeliveryPart{
			PartNo: part.PartNo,
			CallID: part.CallID,
			RPMR:   part.RPMR,
			SentAt: part.SentAt,
		})
	}
	return db.CreateSMSDelivery(db.SMSDelivery{
		MessageID: draft.MessageID,
		IMSI:      draft.IMSI,
		DeviceID:  draft.DeviceID,
		Peer:      draft.Peer,
		Content:   draft.Content,
		CreatedAt: draft.CreatedAt,
	}, parts)
}

func (vowifiDeliveryStore) ApplySMSDeliveryPartReport(report messaging.DeliveryPartReport) (messaging.DeliveryPartMatch, error) {
	part, err := db.ApplySMSDeliveryPartReport(db.SMSDeliveryPartReport{
		MessageID: report.MessageID,
		PartNo:    report.PartNo,
		InReplyTo: report.InReplyTo,
		CallID:    report.CallID,
		DeviceID:  report.DeviceID,
		RPMR:      report.RPMR,
		State:     report.State,
		SIPCode:   report.SIPCode,
		RPCause:   report.RPCause,
		ErrorText: report.ErrorText,
		At:        report.At,
	})
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return messaging.DeliveryPartMatch{}, messaging.ErrDeliveryNotFound
		}
		return messaging.DeliveryPartMatch{}, err
	}
	return messaging.DeliveryPartMatch{
		MessageID: part.MessageID,
		PartNo:    part.PartNo,
		State:     part.State,
	}, nil
}

func (vowifiDeliveryStore) GetSMSDeliveryStatus(messageID string) (*messaging.DeliveryStatus, error) {
	status, err := db.GetSMSDeliveryStatus(messageID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, messaging.ErrDeliveryNotFound
		}
		return nil, err
	}
	out := &messaging.DeliveryStatus{
		MessageID:  status.MessageID,
		IMSI:       status.IMSI,
		ICCID:      status.ICCID,
		DeviceID:   status.DeviceID,
		Peer:       status.Peer,
		Content:    status.Content,
		PartsTotal: status.PartsTotal,
		Acks:       status.Acks,
		State:      status.State,
		LastError:  status.LastError,
		CreatedAt:  status.CreatedAt,
		UpdatedAt:  status.UpdatedAt,
		Parts:      make([]messaging.DeliveryPartStatus, 0, len(status.Parts)),
	}
	for _, p := range status.Parts {
		out.Parts = append(out.Parts, messaging.DeliveryPartStatus{
			PartNo:      p.PartNo,
			CallID:      p.CallID,
			InReplyTo:   p.InReplyTo,
			RPMR:        p.RPMR,
			State:       p.State,
			SIPCode:     p.SIPCode,
			RPCause:     p.RPCause,
			RPCauseText: messaging.RPCauseText(p.RPCause),
			ErrorText:   p.ErrorText,
			SentAt:      p.SentAt,
			ReportAt:    p.ReportAt,
			CreatedAt:   p.CreatedAt,
			UpdatedAt:   p.UpdatedAt,
		})
	}
	return out, nil
}
