package imscore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/emiago/sipgo/sip"
	swusim "github.com/iniwex5/vowifi-go/engine/sim"
	"github.com/iniwex5/vowifi-go/internal/smscodec"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
)

var (
	ErrNotRegistered       = errors.New("IMS service is not registered")
	ErrNoTransport         = errors.New("IMS SMS transport unavailable")
	ErrNoSIPTransport      = errors.New("IMS SIP transport unavailable")
	ErrNoAKAProvider       = errors.New("IMS AKA provider unavailable")
	ErrSubmitReportTimeout = errors.New("submit-report timeout")
)

type SMSTransport interface {
	SendSMSRPData(context.Context, OutboundSMSMessage) (SMSPartResult, error)
}

type SIPTransport interface {
	Do(context.Context, *sip.Request) (*sip.Response, error)
}

type SIPInboundMESSAGEHandler func(context.Context, *sip.Request) (*sip.Response, error)

type SIPInboundTransport interface {
	SetInboundMESSAGEHandler(SIPInboundMESSAGEHandler)
	StartInbound(context.Context) error
}

type OutboundSMSMessage struct {
	MessageID  string
	DeviceID   string
	IMSI       string
	To         string
	Text       string
	PartNo     int
	PartsTotal int
	RPMR       int
	CallID     string
	TPDU       []byte
	RPDU       []byte
	SIPRequest *sip.Request
}

type SMSPartResult struct {
	CallID  string
	SIPCode int
	RPDU    []byte
}

type Config struct {
	DeviceID              string
	IMSI                  string
	DeliveryStore         messaging.DeliveryStore
	Dispatch              eventhost.Dispatcher
	SMSTransport          SMSTransport
	SIPTransport          SIPTransport
	SIM                   swusim.AKAProvider
	IPSec3GPPInstaller    IPSec3GPPInstaller
	SIP                   SIPMessageConfig
	RegisterRetryInterval time.Duration
	SubmitReportTimeout   time.Duration
	Now                   func() time.Time
	NewMessageID          func() string
}

type Service struct {
	deviceID               string
	imsi                   string
	store                  messaging.DeliveryStore
	dispatch               eventhost.Dispatcher
	smsTx                  SMSTransport
	sipTx                  SIPTransport
	sim                    swusim.AKAProvider
	domain                 string
	privateID              string
	publicID               string
	mcc                    string
	mnc                    string
	imei                   string
	deviceModel            string
	localHost              string
	localPort              int
	transport              string
	pani                   string
	icsiRef                string
	supportedHeader        string
	allowHeader            string
	secAgreeMode           string
	securityClient         []SecurityMechanism
	securityClientHeader   string
	securityVerifyHeader   string
	securityClientSPI      uint32
	securityClientPort     int
	strictSecurityServer   bool
	remoteAddr             string
	ipsec3gppInstaller     IPSec3GPPInstaller
	ipsec3gppCleanup       func() error
	ipsec3gppInstalled     bool
	securityInstallMu      sync.Mutex
	registerRetryInterval  time.Duration
	submitReportTimeout    time.Duration
	now                    func() time.Time
	newID                  func() string
	rpMR                   atomic.Uint32
	registered             atomic.Bool
	smsReady               atomic.Bool
	startMu                sync.Mutex
	cancel                 context.CancelFunc
	done                   chan struct{}
	pendingReportMu        sync.Mutex
	pendingReportByCallID  map[string]*smsPendingReport
	pendingReportByNormID  map[string]*smsPendingReport
	pendingReportsByRPMR   map[int][]*smsPendingReport
	fragmentMu             sync.Mutex
	fragmentCache          map[string][]smsFragment
	fragmentRecent         map[string]time.Time
	fragmentAuditFailures  []fragmentAuditFailure
	fragmentArrivedTotal   int64
	fragmentAssembledOK    int64
	fragmentTimeoutDegrade int64
	fragmentOrphanLate     int64
	fragmentDup            int64
}

func NewService(cfg Config) *Service {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	newID := cfg.NewMessageID
	if newID == nil {
		newID = newMessageID
	}
	submitReportTimeout := cfg.SubmitReportTimeout
	if submitReportTimeout == 0 {
		submitReportTimeout = defaultMOSubmitReportTimeout
	}
	return &Service{
		deviceID:              strings.TrimSpace(cfg.DeviceID),
		imsi:                  strings.TrimSpace(cfg.IMSI),
		store:                 cfg.DeliveryStore,
		dispatch:              cfg.Dispatch,
		smsTx:                 cfg.SMSTransport,
		sipTx:                 cfg.SIPTransport,
		sim:                   cfg.SIM,
		ipsec3gppInstaller:    cfg.IPSec3GPPInstaller,
		domain:                strings.TrimSpace(cfg.SIP.Domain),
		privateID:             strings.TrimSpace(cfg.SIP.PrivateIdentity),
		publicID:              strings.TrimSpace(cfg.SIP.PublicIdentity),
		mcc:                   strings.TrimSpace(cfg.SIP.MCC),
		mnc:                   strings.TrimSpace(cfg.SIP.MNC),
		imei:                  strings.TrimSpace(cfg.SIP.IMEI),
		deviceModel:           strings.TrimSpace(cfg.SIP.DeviceModel),
		localHost:             strings.TrimSpace(cfg.SIP.LocalHost),
		localPort:             cfg.SIP.LocalPort,
		transport:             strings.TrimSpace(cfg.SIP.Transport),
		pani:                  strings.TrimSpace(cfg.SIP.PAccessNetworkInfo),
		icsiRef:               strings.TrimSpace(cfg.SIP.ICSIRef),
		supportedHeader:       strings.TrimSpace(cfg.SIP.SupportedHeader),
		allowHeader:           strings.TrimSpace(cfg.SIP.AllowHeader),
		secAgreeMode:          strings.TrimSpace(cfg.SIP.SecAgreeMode),
		securityClient:        append([]SecurityMechanism(nil), cfg.SIP.SecurityClientMechanisms...),
		securityClientSPI:     cfg.SIP.SecurityClientSPI,
		securityClientPort:    cfg.SIP.SecurityClientPort,
		strictSecurityServer:  cfg.SIP.StrictSecurityServerOffer,
		remoteAddr:            strings.TrimSpace(cfg.SIP.RemoteAddr),
		registerRetryInterval: cfg.RegisterRetryInterval,
		submitReportTimeout:   submitReportTimeout,
		now:                   now,
		newID:                 newID,
	}
}

func (s *Service) SendSMSWithOptions(ctx context.Context, to, text string, opts messaging.SendOptions) (messaging.SendOutcome, error) {
	if s == nil {
		return messaging.SendOutcome{}, ErrNotRegistered
	}
	if ctx == nil {
		ctx = context.Background()
	}
	to = strings.TrimSpace(to)
	if to == "" {
		return messaging.SendOutcome{}, errors.New("SMS target is empty")
	}
	tx := s.smsTx
	usingSIPTransport := false
	if tx == nil {
		if s.sipTx == nil {
			return messaging.SendOutcome{}, ErrNoTransport
		}
		if !s.IsRegistered() {
			return messaging.SendOutcome{}, ErrNotRegistered
		}
		tx = sipSMSTransport{svc: s}
		usingSIPTransport = true
	}

	tpdus, _, err := smscodec.BuildSubmitTPDUsWithOptions(to, text, smscodec.SubmitOptions{
		Encoding: smscodec.SMSEncoding(opts.Encoding),
	})
	if err != nil {
		return messaging.SendOutcome{}, err
	}
	messageID := s.newID()
	if strings.TrimSpace(messageID) == "" {
		messageID = newMessageID()
	}
	now := s.now()
	if s.store != nil {
		if err := s.store.CreateSMSDelivery(messageID, s.imsi, s.deviceID, to, text, len(tpdus), now); err != nil {
			return messaging.SendOutcome{}, err
		}
	}

	acked := 0
	for idx, tpdu := range tpdus {
		partNo := idx + 1
		rpMR := int(s.nextRPMR())
		rpdu, err := smscodec.BuildRPData(byte(rpMR), tpdu, to)
		if err != nil {
			_ = s.markDeliveryFailed(messageID, err)
			return messaging.SendOutcome{}, err
		}
		callID := fmt.Sprintf("%s-%d", messageID, partNo)
		if s.store != nil {
			if err := s.store.UpsertSMSDeliveryPart(messageID, partNo, callID, rpMR, "pending", now); err != nil {
				return messaging.SendOutcome{}, err
			}
		}
		msg := OutboundSMSMessage{
			MessageID:  messageID,
			DeviceID:   s.deviceID,
			IMSI:       s.imsi,
			To:         to,
			Text:       text,
			PartNo:     partNo,
			PartsTotal: len(tpdus),
			RPMR:       rpMR,
			CallID:     callID,
			TPDU:       append([]byte(nil), tpdu...),
			RPDU:       rpdu,
		}
		if req, err := s.buildOutboundMESSAGE(msg); err == nil {
			msg.SIPRequest = req
		} else if usingSIPTransport {
			_ = s.markDeliveryFailed(messageID, err)
			return messaging.SendOutcome{}, err
		}
		var pending *smsPendingReport
		if usingSIPTransport {
			pending = s.registerPendingSMSReport(messageID, partNo, callID, rpMR, now)
		}
		result, err := tx.SendSMSRPData(ctx, msg)
		if err != nil {
			s.unregisterPendingSMSReport(pending)
			_ = s.markDeliveryFailed(messageID, err)
			return messaging.SendOutcome{}, err
		}
		if strings.TrimSpace(result.CallID) != "" && result.CallID != callID {
			callID = strings.TrimSpace(result.CallID)
			s.updatePendingSMSReportCallID(pending, callID)
			if s.store != nil {
				if err := s.store.UpsertSMSDeliveryPart(messageID, partNo, callID, rpMR, "pending", now); err != nil {
					return messaging.SendOutcome{}, err
				}
			}
		}
		if isPositiveSIPCode(result.SIPCode) {
			if len(result.RPDU) == 0 && usingSIPTransport {
				s.maybeNotifySMSReady(ctx)
				report, err := s.waitPendingSMSReport(ctx, pending)
				if err != nil {
					state := "failed"
					if errors.Is(err, ErrSubmitReportTimeout) {
						state = "timeout"
					}
					_ = s.markSMSPartReport(messageID, callID, rpMR, state, result.SIPCode, 0, err.Error())
					_ = s.markDeliveryFailed(messageID, err)
					return messaging.SendOutcome{}, err
				}
				switch report.State {
				case "acked":
					acked++
				case "failed":
					errText := strings.TrimSpace(report.ErrorText)
					if errText == "" {
						errText = messaging.RPCauseText(report.RPCause)
					}
					err := fmt.Errorf("RP-ERROR cause %d", report.RPCause)
					if errText != "" {
						err = fmt.Errorf("RP-ERROR cause %d: %s", report.RPCause, errText)
					}
					_ = s.markDeliveryFailed(messageID, err)
					return messaging.SendOutcome{}, err
				case "timeout":
					err := ErrSubmitReportTimeout
					_ = s.markDeliveryFailed(messageID, err)
					return messaging.SendOutcome{}, err
				}
			}
			if len(result.RPDU) > 0 {
				s.unregisterPendingSMSReport(pending)
				class := smscodec.ClassifyRPDU(result.RPDU)
				switch class.Name {
				case "rp-ack":
					acked++
					if usingSIPTransport {
						s.maybeNotifySMSReady(ctx)
					}
					if s.store != nil {
						_, _ = s.store.MarkSMSDeliveryPartReport("", callID, s.deviceID, rpMR, "acked", result.SIPCode, 0, "", s.now())
					}
				case "rp-error":
					errText := messaging.RPCauseText(int(class.Cause))
					if s.store != nil {
						_, _ = s.store.MarkSMSDeliveryPartReport("", callID, s.deviceID, rpMR, "failed", result.SIPCode, int(class.Cause), errText, s.now())
					}
					err := fmt.Errorf("RP-ERROR cause %d", class.Cause)
					_ = s.markDeliveryFailed(messageID, err)
					return messaging.SendOutcome{}, err
				default:
					err := fmt.Errorf("unexpected IMS SMS RPDU type %q", class.Name)
					_ = s.markDeliveryFailed(messageID, err)
					return messaging.SendOutcome{}, err
				}
			}
		}
	}
	if s.store != nil {
		if acked > 0 {
			_ = s.store.RecomputeSMSDelivery(messageID, s.now())
		} else {
			_ = s.store.UpdateSMSDeliveryState(messageID, "pending", "", 0, s.now())
		}
	}
	if s.dispatch != nil {
		s.dispatch.Dispatch(ctx, eventhost.SMSSent{
			DevID:      s.deviceID,
			TargetURI:  to,
			Content:    text,
			Time:       s.now(),
			TotalParts: len(tpdus),
		})
	}
	state := "pending"
	if acked == len(tpdus) {
		state = "acked"
	}
	return messaging.SendOutcome{MessageID: messageID, PartsTotal: len(tpdus), DeliveryState: state}, nil
}

func (s *Service) SendUSSD(context.Context, string) (*messaging.USSDResult, error) {
	return nil, ErrNotRegistered
}

func (s *Service) ContinueUSSD(context.Context, string, string) (*messaging.USSDResult, error) {
	return nil, ErrNotRegistered
}

func (s *Service) CancelUSSD(context.Context, string) error {
	return ErrNotRegistered
}

func (s *Service) GetSMSDeliveryStatus(messageID string) (*messaging.DeliveryStatus, error) {
	if s == nil || s.store == nil {
		return nil, messaging.ErrDeliveryNotFound
	}
	return s.store.GetSMSDeliveryStatus(messageID)
}

func (s *Service) nextRPMR() byte {
	return byte(s.rpMR.Add(1) - 1)
}

func (s *Service) markDeliveryFailed(messageID string, err error) error {
	if s == nil || s.store == nil {
		return nil
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	return s.store.UpdateSMSDeliveryState(messageID, "failed", msg, 0, s.now())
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
