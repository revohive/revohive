package db

import (
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
)

const (
	SMSDeliveryStatePending    = "pending"
	SMSDeliveryStatePartialAck = "partial_ack"
	SMSDeliveryStateAcked      = "acked"
	SMSDeliveryStateFailed     = "failed"
	SMSDeliveryStateUnknown    = "unknown"
)

const (
	SMSDeliveryPartStatePending = "pending"
	SMSDeliveryPartStateAcked   = "acked"
	SMSDeliveryPartStateFailed  = "failed"
	SMSDeliveryPartStateTimeout = "timeout"
	SMSDeliveryPartStateUnknown = "unknown"
)

// SMSDelivery 记录一条上行短信(message 级别)的发送追踪状态。
type SMSDelivery struct {
	MessageID  string    `gorm:"column:message_id;primaryKey" json:"message_id"`
	IMSI       string    `gorm:"column:imsi;index" json:"imsi"`
	ICCID      string    `gorm:"column:iccid;index" json:"iccid"`
	DeviceID   string    `gorm:"column:device_id;index" json:"device_id"`
	Peer       string    `gorm:"column:peer;index" json:"peer"`
	Content    string    `gorm:"column:content" json:"content"`
	PartsTotal int       `gorm:"column:parts_total" json:"parts_total"`
	Acks       int       `gorm:"column:acks" json:"acks"`
	State      string    `gorm:"column:state;index" json:"state"`
	LastError  string    `gorm:"column:last_error" json:"last_error"`
	CreatedAt  time.Time `gorm:"column:created_at" json:"created_at"`
	UpdatedAt  time.Time `gorm:"column:updated_at" json:"updated_at"`
}

func (SMSDelivery) TableName() string { return "sms_delivery" }

// SMSDeliveryPart 记录一条上行短信分片(part 级别)的发送与回执状态。
type SMSDeliveryPart struct {
	ID        uint       `gorm:"primaryKey" json:"id"`
	MessageID string     `gorm:"column:message_id;uniqueIndex:uk_sms_delivery_part_message_part,priority:1" json:"message_id"`
	PartNo    int        `gorm:"column:part_no;uniqueIndex:uk_sms_delivery_part_message_part,priority:2" json:"part_no"`
	CallID    string     `gorm:"column:call_id;index" json:"call_id"`
	InReplyTo string     `gorm:"column:in_reply_to;index" json:"in_reply_to"`
	RPMR      int        `gorm:"column:rp_mr;index" json:"rp_mr"`
	State     string     `gorm:"column:state;index" json:"state"`
	SIPCode   int        `gorm:"column:sip_code" json:"sip_code"`
	RPCause   int        `gorm:"column:rp_cause" json:"rp_cause"`
	ErrorText string     `gorm:"column:error_text" json:"error_text"`
	SentAt    time.Time  `gorm:"column:sent_at;index" json:"sent_at"`
	ReportAt  *time.Time `gorm:"column:report_at;index" json:"report_at,omitempty"`
	CreatedAt time.Time  `gorm:"column:created_at" json:"created_at"`
	UpdatedAt time.Time  `gorm:"column:updated_at" json:"updated_at"`
}

func (SMSDeliveryPart) TableName() string { return "sms_delivery_part" }

// SMSDeliveryStatus 用于 API 返回 message 及其分片状态。
type SMSDeliveryStatus struct {
	MessageID  string            `json:"message_id"`
	IMSI       string            `json:"imsi"`
	ICCID      string            `json:"iccid"`
	DeviceID   string            `json:"device_id"`
	Peer       string            `json:"peer"`
	Content    string            `json:"content"`
	PartsTotal int               `json:"parts_total"`
	Acks       int               `json:"acks"`
	State      string            `json:"state"`
	LastError  string            `json:"last_error"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
	Parts      []SMSDeliveryPart `json:"parts"`
}

type SMSDeliveryPartReport struct {
	MessageID string
	PartNo    int
	InReplyTo string
	CallID    string
	DeviceID  string
	RPMR      int
	State     string
	SIPCode   int
	RPCause   int
	ErrorText string
	At        time.Time
}

func CreateSMSDelivery(delivery SMSDelivery, parts []SMSDeliveryPart) error {
	if DB == nil {
		return nil
	}
	messageID := strings.TrimSpace(delivery.MessageID)
	if messageID == "" {
		return errors.New("message_id 不能为空")
	}
	if len(parts) == 0 {
		return errors.New("SMS delivery parts 不能为空")
	}
	at := delivery.CreatedAt
	if at.IsZero() {
		at = time.Now()
	}
	delivery.MessageID = messageID
	delivery.IMSI = strings.TrimSpace(delivery.IMSI)
	delivery.ICCID = GetICCIDForIMSI(delivery.IMSI)
	delivery.DeviceID = strings.TrimSpace(delivery.DeviceID)
	delivery.Peer = strings.TrimSpace(delivery.Peer)
	delivery.PartsTotal = len(parts)
	delivery.Acks = 0
	delivery.State = SMSDeliveryStatePending
	delivery.LastError = ""
	delivery.CreatedAt = at
	delivery.UpdatedAt = at

	seen := make([]bool, len(parts)+1)
	for i := range parts {
		part := &parts[i]
		if part.PartNo < 1 || part.PartNo > len(parts) || seen[part.PartNo] {
			return errors.New("SMS delivery part_no 必须连续且唯一")
		}
		seen[part.PartNo] = true
		part.MessageID = messageID
		part.CallID = strings.TrimSpace(part.CallID)
		part.InReplyTo = ""
		part.State = SMSDeliveryPartStatePending
		part.SIPCode = 0
		part.RPCause = 0
		part.ErrorText = ""
		part.ReportAt = nil
		if part.SentAt.IsZero() {
			part.SentAt = at
		}
		part.CreatedAt = at
		part.UpdatedAt = at
	}
	for partNo := 1; partNo <= len(parts); partNo++ {
		if !seen[partNo] {
			return errors.New("SMS delivery part_no 必须连续且唯一")
		}
	}

	return DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&delivery).Error; err != nil {
			return err
		}
		return tx.Create(&parts).Error
	})
}

func ApplySMSDeliveryPartReport(report SMSDeliveryPartReport) (SMSDeliveryPart, error) {
	if DB == nil {
		return SMSDeliveryPart{}, gorm.ErrRecordNotFound
	}
	at := report.At
	if at.IsZero() {
		at = time.Now()
	}
	state := strings.TrimSpace(report.State)
	if state == "" {
		state = SMSDeliveryPartStateFailed
	}
	switch state {
	case SMSDeliveryPartStatePending, SMSDeliveryPartStateAcked, SMSDeliveryPartStateFailed, SMSDeliveryPartStateTimeout, SMSDeliveryPartStateUnknown:
	default:
		return SMSDeliveryPart{}, errors.New("SMS delivery part state 非法")
	}

	messageID := strings.TrimSpace(report.MessageID)
	deviceID := strings.TrimSpace(report.DeviceID)
	inReplyTo := strings.TrimSpace(report.InReplyTo)
	callID := strings.TrimSpace(report.CallID)
	var part SMSDeliveryPart
	err := DB.Transaction(func(tx *gorm.DB) error {
		baseQuery := func() *gorm.DB {
			q := tx.Model(&SMSDeliveryPart{})
			if deviceID != "" {
				q = q.Joins("JOIN sms_delivery ON sms_delivery.message_id = sms_delivery_part.message_id").
					Where("sms_delivery.device_id = ?", deviceID)
			}
			return q
		}
		findLatest := func(q *gorm.DB) (SMSDeliveryPart, error) {
			var candidate SMSDeliveryPart
			err := q.Order("sms_delivery_part.created_at desc").First(&candidate).Error
			return candidate, err
		}

		var findErr error
		exactMatch := messageID != "" || report.PartNo > 0
		if exactMatch {
			if messageID == "" || report.PartNo <= 0 {
				return errors.New("SMS delivery report 精确匹配需要 message_id 和 part_no")
			}
			part, findErr = findLatest(baseQuery().Where(
				"sms_delivery_part.message_id = ? AND sms_delivery_part.part_no = ?", messageID, report.PartNo,
			))
			if findErr != nil {
				return findErr
			}
		}
		if part.ID == 0 && inReplyTo != "" {
			part, findErr = findLatest(baseQuery().Where("sms_delivery_part.call_id = ?", inReplyTo))
		}
		if findErr != nil && !errors.Is(findErr, gorm.ErrRecordNotFound) {
			return findErr
		}
		if part.ID == 0 && callID != "" {
			part, findErr = findLatest(baseQuery().Where("sms_delivery_part.call_id = ?", callID))
		}
		if findErr != nil && !errors.Is(findErr, gorm.ErrRecordNotFound) {
			return findErr
		}
		if part.ID == 0 && report.RPMR >= 0 {
			cutoff := at.Add(-120 * time.Second)
			part, findErr = findLatest(baseQuery().
				Where("sms_delivery_part.rp_mr = ? AND sms_delivery_part.created_at >= ?", report.RPMR, cutoff).
				Where("sms_delivery_part.state IN ?", []string{SMSDeliveryPartStatePending, SMSDeliveryPartStateAcked, SMSDeliveryPartStateFailed, SMSDeliveryPartStateTimeout, SMSDeliveryPartStateUnknown}))
			if findErr != nil && !errors.Is(findErr, gorm.ErrRecordNotFound) {
				return findErr
			}
		}
		if part.ID == 0 {
			return gorm.ErrRecordNotFound
		}

		reportAt := at
		updates := map[string]any{
			"state":      state,
			"sip_code":   report.SIPCode,
			"rp_cause":   report.RPCause,
			"error_text": strings.TrimSpace(report.ErrorText),
			"report_at":  &reportAt,
			"updated_at": at,
		}
		if inReplyTo != "" {
			updates["in_reply_to"] = inReplyTo
		}
		if err := tx.Model(&SMSDeliveryPart{}).Where("id = ?", part.ID).Updates(updates).Error; err != nil {
			return err
		}
		if err := tx.First(&part, part.ID).Error; err != nil {
			return err
		}
		return recomputeSMSDelivery(tx, part.MessageID, at)
	})
	if err != nil {
		return SMSDeliveryPart{}, err
	}
	return part, nil
}

func recomputeSMSDelivery(tx *gorm.DB, messageID string, at time.Time) error {
	var delivery SMSDelivery
	if err := tx.Where("message_id = ?", messageID).First(&delivery).Error; err != nil {
		return err
	}
	var storedParts int64
	if err := tx.Model(&SMSDeliveryPart{}).Where("message_id = ?", messageID).Count(&storedParts).Error; err != nil {
		return err
	}
	var acked int64
	if err := tx.Model(&SMSDeliveryPart{}).Where("message_id = ? AND state = ?", messageID, SMSDeliveryPartStateAcked).Count(&acked).Error; err != nil {
		return err
	}
	var failedPart SMSDeliveryPart
	failErr := tx.Model(&SMSDeliveryPart{}).
		Where("message_id = ? AND state IN ?", messageID, []string{SMSDeliveryPartStateFailed, SMSDeliveryPartStateTimeout}).
		Order("updated_at desc").
		First(&failedPart).Error
	state := SMSDeliveryStatePending
	lastError := ""
	if failErr == nil {
		state = SMSDeliveryStateFailed
		lastError = strings.TrimSpace(failedPart.ErrorText)
	} else if errors.Is(failErr, gorm.ErrRecordNotFound) {
		var unknownPart SMSDeliveryPart
		unknownErr := tx.Model(&SMSDeliveryPart{}).
			Where("message_id = ? AND state = ?", messageID, SMSDeliveryPartStateUnknown).
			Order("updated_at desc").
			First(&unknownPart).Error
		hasUnknown := unknownErr == nil
		if hasUnknown {
			state = SMSDeliveryStateUnknown
			lastError = strings.TrimSpace(unknownPart.ErrorText)
		} else if !errors.Is(unknownErr, gorm.ErrRecordNotFound) {
			return unknownErr
		}
		expected := int64(delivery.PartsTotal)
		if storedParts > expected {
			expected = storedParts
		}
		if !hasUnknown {
			if expected > 0 && acked == expected {
				state = SMSDeliveryStateAcked
			} else if acked > 0 {
				state = SMSDeliveryStatePartialAck
			}
		}
	} else {
		return failErr
	}

	return tx.Model(&SMSDelivery{}).Where("message_id = ?", messageID).Updates(map[string]any{
		"acks":       int(acked),
		"state":      state,
		"last_error": lastError,
		"updated_at": at,
	}).Error
}

func GetSMSDeliveryStatus(messageID string) (*SMSDeliveryStatus, error) {
	if DB == nil {
		return nil, gorm.ErrRecordNotFound
	}
	messageID = strings.TrimSpace(messageID)
	if messageID == "" {
		return nil, gorm.ErrRecordNotFound
	}
	var delivery SMSDelivery
	if err := DB.Where("message_id = ?", messageID).First(&delivery).Error; err != nil {
		return nil, err
	}
	var parts []SMSDeliveryPart
	if err := DB.Where("message_id = ?", messageID).Order("part_no asc").Find(&parts).Error; err != nil {
		return nil, err
	}
	out := &SMSDeliveryStatus{
		MessageID:  delivery.MessageID,
		IMSI:       delivery.IMSI,
		ICCID:      delivery.ICCID,
		DeviceID:   delivery.DeviceID,
		Peer:       delivery.Peer,
		Content:    delivery.Content,
		PartsTotal: delivery.PartsTotal,
		Acks:       delivery.Acks,
		State:      delivery.State,
		LastError:  delivery.LastError,
		CreatedAt:  delivery.CreatedAt,
		UpdatedAt:  delivery.UpdatedAt,
		Parts:      parts,
	}
	return out, nil
}
