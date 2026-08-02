package messaging

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var ErrDeliveryNotFound = errors.New("sms delivery not found")

type suppressSendTGSuccessKey struct{}

func WithSuppressSendTGSuccess(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, suppressSendTGSuccessKey{}, true)
}

func SuppressSendTGSuccess(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(suppressSendTGSuccessKey{}).(bool)
	return v
}

type SendOptions struct {
	Encoding string
}

type SendOutcome struct {
	MessageID     string
	PartsTotal    int
	DeliveryState string
}

type USSDResult struct {
	Status    int    `json:"status"`
	Text      string `json:"text"`
	RawText   string `json:"raw_text"`
	DCS       int    `json:"dcs"`
	SessionID string `json:"session_id,omitempty"`
}

type DeliveryStatus struct {
	MessageID  string               `json:"message_id"`
	IMSI       string               `json:"imsi"`
	ICCID      string               `json:"iccid"`
	DeviceID   string               `json:"device_id"`
	Peer       string               `json:"peer"`
	Content    string               `json:"content"`
	PartsTotal int                  `json:"parts_total"`
	Acks       int                  `json:"acks"`
	State      string               `json:"state"`
	LastError  string               `json:"last_error"`
	CreatedAt  time.Time            `json:"created_at"`
	UpdatedAt  time.Time            `json:"updated_at"`
	Parts      []DeliveryPartStatus `json:"parts"`
}

type DeliveryPartStatus struct {
	PartNo      int        `json:"part_no"`
	CallID      string     `json:"call_id"`
	InReplyTo   string     `json:"in_reply_to"`
	RPMR        int        `json:"rp_mr"`
	State       string     `json:"state"`
	SIPCode     int        `json:"sip_code"`
	RPCause     int        `json:"rp_cause"`
	RPCauseText string     `json:"rp_cause_text"`
	ErrorText   string     `json:"error_text"`
	SentAt      time.Time  `json:"sent_at"`
	ReportAt    *time.Time `json:"report_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

type DeliveryPartMatch struct {
	MessageID string
	PartNo    int
	State     string
}

type DeliveryDraft struct {
	MessageID string
	IMSI      string
	DeviceID  string
	Peer      string
	Content   string
	CreatedAt time.Time
	Parts     []DeliveryPartDraft
}

type DeliveryPartDraft struct {
	PartNo int
	CallID string
	RPMR   int
	SentAt time.Time
}

type DeliveryPartReport struct {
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

type DeliveryStore interface {
	CreateSMSDelivery(DeliveryDraft) error
	ApplySMSDeliveryPartReport(DeliveryPartReport) (DeliveryPartMatch, error)
	GetSMSDeliveryStatus(messageID string) (*DeliveryStatus, error)
}

type Service interface {
	SendSMSWithOptions(ctx context.Context, to, text string, opts SendOptions) (SendOutcome, error)
	SendUSSD(ctx context.Context, cmd string) (*USSDResult, error)
	ContinueUSSD(ctx context.Context, sessionID, input string) (*USSDResult, error)
	CancelUSSD(ctx context.Context, sessionID string) error
	GetSMSDeliveryStatus(messageID string) (*DeliveryStatus, error)
}

type ServiceStatus struct {
	Registered bool
}

func (s ServiceStatus) IsRegistered() bool {
	return s.Registered
}

func RPCauseText(code int) string {
	switch code {
	case 0:
		return ""
	case 1:
		return "Unassigned number"
	case 8:
		return "Operator determined barring"
	case 10:
		return "Call barred"
	case 21:
		return "Short message transfer rejected"
	case 27:
		return "Destination out of order"
	case 28:
		return "Unidentified subscriber"
	case 38:
		return "Network out of order"
	case 41:
		return "Temporary failure"
	case 42:
		return "Congestion"
	case 47:
		return "Resources unavailable"
	case 69:
		return "Requested facility not implemented"
	case 95:
		return "Invalid message"
	case 111:
		return "Protocol error"
	default:
		return fmt.Sprintf("RP cause %d", code)
	}
}
