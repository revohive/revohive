package eventhost

import (
	"context"
	"time"

	"github.com/iniwex5/vowifi-go/smscodec"
)

const (
	EventTypeSMSReceived        = "sms_received"
	EventTypeSMSSent            = "sms_sent"
	EventTypeLocalNumberLearned = "local_number_learned"
	EventTypeIMSRegistered      = "ims_registered"
	EventTypeSMSReady           = "sms_ready"
	EventTypeIMSRecoveryNeeded  = "ims_recovery_needed"
	EventTypeLogNotify          = "log_notify"
	EventTypeGeneric            = "generic"
)

type Event interface {
	Type() string
	DeviceID() string
}

type Dispatcher interface {
	Dispatch(ctx context.Context, e Event)
}

type SMSReceived struct {
	DevID   string
	Sender  string
	Content smscodec.Content
	Time    time.Time
}

func (e SMSReceived) Type() string     { return EventTypeSMSReceived }
func (e SMSReceived) DeviceID() string { return e.DevID }

type SMSSent struct {
	DevID      string
	TargetURI  string
	Content    string
	Time       time.Time
	TotalParts int
}

func (e SMSSent) Type() string     { return EventTypeSMSSent }
func (e SMSSent) DeviceID() string { return e.DevID }

type LocalNumberLearned struct {
	DevID  string
	IMSI   string
	Number string
	Source string
}

func (e LocalNumberLearned) Type() string     { return EventTypeLocalNumberLearned }
func (e LocalNumberLearned) DeviceID() string { return e.DevID }

type IMSRegistered struct {
	DevID string
	IMSI  string
	Time  time.Time
}

func (e IMSRegistered) Type() string     { return EventTypeIMSRegistered }
func (e IMSRegistered) DeviceID() string { return e.DevID }

type SMSReady struct {
	DevID string
	IMSI  string
	Time  time.Time
}

func (e SMSReady) Type() string     { return EventTypeSMSReady }
func (e SMSReady) DeviceID() string { return e.DevID }

type IMSRecoveryNeeded struct {
	DevID  string
	Reason string
	Time   time.Time
}

func (e IMSRecoveryNeeded) Type() string     { return EventTypeIMSRecoveryNeeded }
func (e IMSRecoveryNeeded) DeviceID() string { return e.DevID }

type LogNotify struct {
	DevID   string
	Message string
}

func (e LogNotify) Type() string     { return EventTypeLogNotify }
func (e LogNotify) DeviceID() string { return e.DevID }

type Generic struct {
	DevID string
	Kind  string
	Data  map[string]any
}

func (e Generic) Type() string {
	if e.Kind != "" {
		return e.Kind
	}
	return EventTypeGeneric
}
func (e Generic) DeviceID() string { return e.DevID }
