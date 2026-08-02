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
	"github.com/iniwex5/vowifi-go/internal/vowifi/sipkit"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"github.com/iniwex5/vowifi-go/smscodec"
	"go.uber.org/zap"
)

var (
	ErrNotRegistered       = errors.New("IMS service is not registered")
	ErrNoTransport         = errors.New("IMS SMS transport unavailable")
	ErrNoSIPTransport      = errors.New("IMS SIP transport unavailable")
	ErrNoAKAProvider       = errors.New("IMS AKA provider unavailable")
	ErrSMSCUnavailable     = errors.New("SMSC is not configured")
	ErrSubmitReportTimeout = errors.New("submit-report timeout")
	ErrSIPRequestNotSent   = errors.New("IMS SIP request was not sent")
	ErrSMSSubmitUnknown    = errors.New("IMS SMS submit outcome is unknown")
)

func sipRequestNotSent(err error) error {
	if err == nil {
		return ErrSIPRequestNotSent
	}
	return fmt.Errorf("%w: %w", ErrSIPRequestNotSent, err)
}

func smsSubmitUnknown(err error) error {
	if err == nil {
		return ErrSMSSubmitUnknown
	}
	return fmt.Errorf("%w: %w", ErrSMSSubmitUnknown, err)
}

type SMSTransport interface {
	SendSMSRPData(context.Context, OutboundSMSMessage) (SMSPartResult, error)
}

type SIPTransport interface {
	Do(context.Context, *sip.Request) (*sip.Response, error)
}

type SIPInboundHandler func(context.Context, *sip.Request) (*sip.Response, error)

type SIPInboundTransport interface {
	SetInboundHandler(sip.RequestMethod, SIPInboundHandler)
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
	CSeq       uint32
}

type SMSPartResult struct {
	CallID  string
	SIPCode int
	RPDU    []byte
}

type Config struct {
	DeviceID                  string
	TraceID                   string
	IMSI                      string
	SMSC                      string
	DeliveryStore             messaging.DeliveryStore
	Dispatch                  eventhost.Dispatcher
	SMSTransport              SMSTransport
	SIPTransport              SIPTransport
	SIM                       swusim.AKAProvider
	IPSec3GPPInstaller        IPSec3GPPInstaller
	RegisterErrorHandler      func(error)
	ReconnectHandler          func(string)
	Logger                    *zap.Logger
	SIP                       SIPMessageConfig
	RegisterRetryInterval     time.Duration
	RegistrationRecoveryDelay time.Duration
	DeregisterTimeout         time.Duration
	SubmitReportTimeout       time.Duration
	Now                       func() time.Time
	NewMessageID              func() string
}

type Service struct {
	deviceID                    string
	traceID                     string
	imsi                        string
	smsc                        string
	store                       messaging.DeliveryStore
	dispatch                    eventhost.Dispatcher
	smsTx                       SMSTransport
	sipTx                       SIPTransport
	sim                         swusim.AKAProvider
	logger                      *zap.Logger
	domain                      string
	privateID                   string
	publicID                    string
	mcc                         string
	mnc                         string
	imei                        string
	deviceModel                 string
	localHost                   string
	localPort                   int
	transport                   string
	userAgent                   string
	routeSet                    []string
	pani                        string
	icsiRef                     string
	smsRoutingMethod            string
	smsRoutingGW                string
	supportedHeader             string
	allowHeader                 string
	contactAccessType           string
	contactUserMode             string
	contactUser                 string
	contactParamOrder           []string
	expiresSeconds              int
	registerMinExpires          atomic.Int64
	registerRouteMode           string
	includePANIAuthenticated    bool
	secAgreeMode                string
	usePlainDigestPlaceholder   bool
	registerCallID              string
	registerFromTag             string
	registerCSeq                uint32
	registerAuthMu              sync.RWMutex
	registerAuthorization       string
	registerAuthorizationProxy  bool
	securityClient              []SecurityMechanism
	securityVerifyHeader        string
	securityClientSPI           uint32
	securityClientSPIs          uint32
	securityClientPort          int
	securityClientPortS         int
	remoteAddr                  string
	registrarMu                 sync.RWMutex
	registrarCandidates         []string
	registrarIndex              int
	registrarUnavailableUntil   map[string]time.Time
	autoRegisterRoute           bool
	enableInitialRejectFallback bool
	registerPolicy              RegisterPolicy
	ipsec3gppInstaller          IPSec3GPPInstaller
	ipsec3gppCleanup            func() error
	ipsec3gppInstalled          bool
	protectedRoute              protectedSIPRoute
	activeSecurityClient        securityClientProposal
	securityInstallMu           sync.Mutex
	registerRetryInterval       time.Duration
	registrationRecoveryDelay   time.Duration
	deregisterTimeout           time.Duration
	submitReportTimeout         time.Duration
	registerErrorHandler        func(error)
	reconnectHandler            func(string)
	now                         func() time.Time
	newID                       func() string
	sipCSeq                     atomic.Uint32
	registered                  atomic.Bool
	contactRegistered           atomic.Bool
	smsReady                    atomic.Bool
	closing                     atomic.Bool
	reconnectTriggering         atomic.Bool
	registrationRecoveryPending atomic.Bool
	smsSendMu                   sync.Mutex
	registerMu                  sync.Mutex
	lifecycleMu                 sync.RWMutex
	associatedPublicAOR         string
	registerRefreshAt           time.Time
	registrationExpiresAt       time.Time
	nextRegisterAttemptAt       time.Time
	subscription                registrationEventSubscription
	lifecycleWake               chan struct{}
	sipKeepaliveMu              sync.RWMutex
	sipKeepalivePolicy          sipKeepalivePolicy
	sipKeepaliveWake            chan struct{}
	startMu                     sync.Mutex
	runCtx                      context.Context
	cancel                      context.CancelFunc
	inboundCancel               context.CancelFunc
	businessCtx                 context.Context
	businessCancel              context.CancelFunc
	done                        chan struct{}
	closeOnce                   sync.Once
	closeDone                   chan struct{}
	closeErr                    error
	rpAckMu                     sync.Mutex
	rpAckStopped                bool
	rpAckJobs                   sync.WaitGroup
	rpAckRetryDelays            []time.Duration
	pendingReportMu             sync.Mutex
	pendingReportByCallID       map[string]*smsPendingReport
	pendingReportByNormID       map[string]*smsPendingReport
	pendingReportsByRPMR        map[int][]*smsPendingReport
	fragmentMu                  sync.Mutex
	fragmentCache               map[string][]smsFragment
	fragmentRecent              map[string]time.Time
	fragmentAuditFailures       []fragmentAuditFailure
	fragmentArrivedTotal        int64
	fragmentAssembledOK         int64
	fragmentTimeoutDegrade      int64
	fragmentOrphanLate          int64
	fragmentDup                 int64
	mtSMSSeenMu                 sync.Mutex
	mtSMSSeen                   map[string]time.Time
	mtSMSDedupHit               atomic.Int64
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
	recoveryDelay := cfg.RegistrationRecoveryDelay
	if recoveryDelay <= 0 {
		recoveryDelay = defaultRegistrationRecoveryDelay
	}
	logger := cfg.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	sipCfg := normalizeRegisterSIPConfig(cfg.SIP)
	registrarCandidates := normalizedRegistrarCandidates(sipCfg.RemoteAddr, sipCfg.RegistrarCandidates)
	remoteAddr := strings.TrimSpace(sipCfg.RemoteAddr)
	if remoteAddr == "" && len(registrarCandidates) > 0 {
		remoteAddr = registrarCandidates[0]
	}
	userAgent := strings.TrimSpace(sipCfg.UserAgent)
	if userAgent == "" {
		userAgent = ResolveUserAgentForModel(sipCfg.DeviceModel)
	}
	routeSet := normalizedRegisterRouteSet(sipCfg.RouteSet)
	autoRegisterRoute := len(routeSet) == 0
	if len(routeSet) == 0 {
		routeSet = DefaultRegisterRouteSet(remoteAddr, sipCfg.Transport)
	}
	contactUser := ""
	if strings.EqualFold(strings.TrimSpace(sipCfg.ContactUserMode), "uuid") {
		contactUser = newContactUUID()
	}
	localHost := strings.TrimSpace(sipCfg.LocalHost)
	businessCtx, businessCancel := context.WithCancel(context.Background())
	return &Service{
		deviceID:                    strings.TrimSpace(cfg.DeviceID),
		traceID:                     strings.TrimSpace(cfg.TraceID),
		imsi:                        strings.TrimSpace(cfg.IMSI),
		smsc:                        strings.TrimSpace(cfg.SMSC),
		store:                       cfg.DeliveryStore,
		dispatch:                    cfg.Dispatch,
		smsTx:                       cfg.SMSTransport,
		sipTx:                       cfg.SIPTransport,
		sim:                         cfg.SIM,
		logger:                      logger,
		ipsec3gppInstaller:          cfg.IPSec3GPPInstaller,
		domain:                      strings.TrimSpace(sipCfg.Domain),
		privateID:                   strings.TrimSpace(sipCfg.PrivateIdentity),
		publicID:                    strings.TrimSpace(sipCfg.PublicIdentity),
		mcc:                         strings.TrimSpace(sipCfg.MCC),
		mnc:                         strings.TrimSpace(sipCfg.MNC),
		imei:                        strings.TrimSpace(sipCfg.IMEI),
		deviceModel:                 strings.TrimSpace(sipCfg.DeviceModel),
		localHost:                   localHost,
		localPort:                   sipCfg.LocalPort,
		transport:                   strings.TrimSpace(sipCfg.Transport),
		userAgent:                   userAgent,
		routeSet:                    routeSet,
		pani:                        strings.TrimSpace(sipCfg.PAccessNetworkInfo),
		icsiRef:                     strings.TrimSpace(sipCfg.ICSIRef),
		smsRoutingMethod:            sipCfg.SMSRoutingMethod,
		smsRoutingGW:                sipCfg.SMSRoutingGW,
		supportedHeader:             strings.TrimSpace(sipCfg.SupportedHeader),
		allowHeader:                 strings.TrimSpace(sipCfg.AllowHeader),
		contactAccessType:           strings.TrimSpace(sipCfg.ContactAccessType),
		contactUserMode:             strings.TrimSpace(sipCfg.ContactUserMode),
		contactUser:                 contactUser,
		contactParamOrder:           append([]string(nil), sipCfg.ContactParamOrder...),
		expiresSeconds:              sipCfg.ExpiresSeconds,
		registerRouteMode:           strings.TrimSpace(sipCfg.RegisterRouteMode),
		includePANIAuthenticated:    sipCfg.IncludePANIAuthenticated,
		secAgreeMode:                strings.TrimSpace(sipCfg.SecAgreeMode),
		usePlainDigestPlaceholder:   sipCfg.UsePlainDigestPlaceholder,
		registerCallID:              sipkit.NewCallID(localHost),
		registerFromTag:             sipkit.NewTag(),
		securityClient:              append([]SecurityMechanism(nil), sipCfg.SecurityClientMechanisms...),
		securityClientSPI:           sipCfg.SecurityClientSPI,
		securityClientSPIs:          sipCfg.SecurityClientSPIs,
		securityClientPort:          sipCfg.SecurityClientPort,
		securityClientPortS:         sipCfg.SecurityClientPortS,
		remoteAddr:                  remoteAddr,
		registrarCandidates:         registrarCandidates,
		registrarUnavailableUntil:   make(map[string]time.Time),
		autoRegisterRoute:           autoRegisterRoute,
		enableInitialRejectFallback: sipCfg.EnableInitialRejectFallback,
		registerPolicy:              cloneRegisterPolicy(sipCfg.RegisterPolicy),
		registerRetryInterval:       cfg.RegisterRetryInterval,
		registrationRecoveryDelay:   recoveryDelay,
		deregisterTimeout:           cfg.DeregisterTimeout,
		submitReportTimeout:         submitReportTimeout,
		registerErrorHandler:        cfg.RegisterErrorHandler,
		reconnectHandler:            cfg.ReconnectHandler,
		now:                         now,
		newID:                       newID,
		lifecycleWake:               make(chan struct{}, 1),
		sipKeepaliveWake:            make(chan struct{}, 1),
		businessCtx:                 businessCtx,
		businessCancel:              businessCancel,
		closeDone:                   make(chan struct{}),
		rpAckRetryDelays:            defaultRPAckRetryDelays(),
	}
}

func (s *Service) SendSMSWithOptions(ctx context.Context, to, text string, opts messaging.SendOptions) (messaging.SendOutcome, error) {
	if s == nil {
		return messaging.SendOutcome{}, ErrNotRegistered
	}
	s.smsSendMu.Lock()
	defer s.smsSendMu.Unlock()
	if s.closing.Load() || s.reconnectTriggering.Load() {
		return messaging.SendOutcome{}, ErrNotRegistered
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancelTransaction := s.businessTransactionContext(ctx)
	defer cancelTransaction()
	to = strings.TrimSpace(to)
	if to == "" {
		return messaging.SendOutcome{}, errors.New("SMS target is empty")
	}
	var err error
	to, err = normalizeSMSRecipient(to, s.mcc)
	if err != nil {
		return messaging.SendOutcome{}, err
	}
	if strings.TrimSpace(text) == "" {
		return messaging.SendOutcome{}, errors.New("SMS text is empty")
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
	smsc := normalizeE164(s.smsc)
	if smsc == "" {
		return messaging.SendOutcome{}, ErrSMSCUnavailable
	}

	tpdus, _, err := smscodec.BuildSubmitTPDUsWithOptions(to, text, smscodec.SubmitOptions{
		Encoding: smscodec.SMSEncoding(opts.Encoding),
	})
	if err != nil {
		return messaging.SendOutcome{}, err
	}
	messages := make([]OutboundSMSMessage, 0, len(tpdus))
	for idx, tpdu := range tpdus {
		partNo := idx + 1
		rpMRByte, err := newRPMR()
		if err != nil {
			return messaging.SendOutcome{}, err
		}
		rpMR := int(rpMRByte)
		rpdu, err := smscodec.BuildRPData(byte(rpMR), tpdu, smsc)
		if err != nil {
			return messaging.SendOutcome{}, err
		}
		callID := newSMSCallID()
		msg := OutboundSMSMessage{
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
			CSeq:       s.nextSIPCSeq(),
		}
		if req, err := s.buildOutboundMESSAGE(msg); err == nil {
			msg.SIPRequest = req
		} else if usingSIPTransport {
			return messaging.SendOutcome{}, err
		}
		messages = append(messages, msg)
	}

	messageID := s.newID()
	if strings.TrimSpace(messageID) == "" {
		messageID = newMessageID()
	}
	messageID = strings.TrimSpace(messageID)
	now := s.now()
	outcome := messaging.SendOutcome{MessageID: messageID, PartsTotal: len(messages), DeliveryState: "pending"}
	for i := range messages {
		messages[i].MessageID = messageID
	}
	if s.store != nil {
		draft := messaging.DeliveryDraft{
			MessageID: messageID,
			IMSI:      s.imsi,
			DeviceID:  s.deviceID,
			Peer:      to,
			Content:   text,
			CreatedAt: now,
			Parts:     make([]messaging.DeliveryPartDraft, 0, len(messages)),
		}
		for _, msg := range messages {
			draft.Parts = append(draft.Parts, messaging.DeliveryPartDraft{
				PartNo: msg.PartNo,
				CallID: msg.CallID,
				RPMR:   msg.RPMR,
				SentAt: now,
			})
		}
		if err := s.store.CreateSMSDelivery(draft); err != nil {
			outcome.DeliveryState = "failed"
			return outcome, fmt.Errorf("create SMS delivery: %w", err)
		}
	}

	acked := 0
	for _, msg := range messages {
		var pending *smsPendingReport
		if usingSIPTransport {
			pending = s.registerPendingSMSReport(messageID, msg.PartNo, msg.CallID, msg.RPMR, now)
		}
		result, err := tx.SendSMSRPData(ctx, msg)
		if err != nil {
			if errors.Is(err, ErrSMSSubmitUnknown) {
				if usingSIPTransport {
					s.maybeNotifySMSReady(ctx)
					report, reportErr := s.waitPendingSMSReport(ctx, pending)
					if reportErr == nil {
						switch report.State {
						case "acked":
							acked++
							if report.StoreError != "" {
								outcome.DeliveryState = smsDeliveryState(acked, len(messages))
								return outcome, errors.New(report.StoreError)
							}
							continue
						case "failed":
							reportErr := errors.New(strings.TrimSpace(report.ErrorText))
							if strings.TrimSpace(report.ErrorText) == "" {
								reportErr = errors.New(formatRPError(report.RPCause))
							}
							outcome.DeliveryState = "failed"
							if report.StoreError != "" {
								reportErr = errors.Join(reportErr, errors.New(report.StoreError))
							}
							return outcome, reportErr
						}
					}
				}
				s.unregisterPendingSMSReport(pending)
				return s.markSMSDeliveryPartUnknown(outcome, msg, result, err)
			}
			s.unregisterPendingSMSReport(pending)
			return s.failSMSDeliveryPart(outcome, msg, result, "failed", 0, err)
		}
		if resultCallID := strings.TrimSpace(result.CallID); resultCallID != "" && resultCallID != msg.CallID {
			s.unregisterPendingSMSReport(pending)
			err := fmt.Errorf("IMS MESSAGE response Call-ID %q does not match request %q", resultCallID, msg.CallID)
			return s.failSMSDeliveryPart(outcome, msg, result, "failed", 0, err)
		}
		if result.SIPCode != 0 && !isPositiveSIPCode(result.SIPCode) {
			err := fmt.Errorf("IMS MESSAGE failed with SIP status %d", result.SIPCode)
			return s.failSMSDeliveryPart(outcome, msg, result, "failed", 0, err)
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
					return s.failSMSDeliveryPart(outcome, msg, result, state, 0, err)
				}
				switch report.State {
				case "acked":
					acked++
					if report.StoreError != "" {
						outcome.DeliveryState = smsDeliveryState(acked, len(messages))
						return outcome, errors.New(report.StoreError)
					}
				case "failed":
					errText := strings.TrimSpace(report.ErrorText)
					if errText == "" {
						errText = formatRPError(report.RPCause)
					}
					err := errors.New(errText)
					outcome.DeliveryState = "failed"
					if report.StoreError != "" {
						err = errors.Join(err, errors.New(report.StoreError))
					}
					return outcome, err
				case "timeout":
					outcome.DeliveryState = "failed"
					return outcome, ErrSubmitReportTimeout
				}
			}
			if len(result.RPDU) > 0 {
				s.unregisterPendingSMSReport(pending)
				rpdu, err := smscodec.DecodeBodyMaybeHex(result.RPDU)
				if err != nil {
					return s.failSMSDeliveryPart(outcome, msg, result, "failed", 0, err)
				}
				class := smscodec.ClassifyRPDU(rpdu)
				switch class.Name {
				case "rp-ack":
					acked++
					if usingSIPTransport {
						s.maybeNotifySMSReady(ctx)
					}
					if err := s.applySMSDeliveryPartReport(msg, result, "acked", 0, ""); err != nil {
						outcome.DeliveryState = smsDeliveryState(acked, len(messages))
						return outcome, err
					}
				case "rp-error":
					err := errors.New(formatRPError(int(class.Cause)))
					return s.failSMSDeliveryPart(outcome, msg, result, "failed", int(class.Cause), err)
				default:
					err := fmt.Errorf("unexpected IMS SMS RPDU type %q", class.Name)
					return s.failSMSDeliveryPart(outcome, msg, result, "failed", 0, err)
				}
			}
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
	outcome.DeliveryState = smsDeliveryState(acked, len(messages))
	return outcome, nil
}

func (s *Service) failSMSDeliveryPart(outcome messaging.SendOutcome, msg OutboundSMSMessage, result SMSPartResult, state string, rpCause int, sendErr error) (messaging.SendOutcome, error) {
	outcome.DeliveryState = "failed"
	if sendErr == nil {
		sendErr = errors.New("SMS delivery failed")
	}
	errText := ""
	if sendErr != nil {
		errText = sendErr.Error()
	}
	if storeErr := s.applySMSDeliveryPartReport(msg, result, state, rpCause, errText); storeErr != nil {
		sendErr = errors.Join(sendErr, storeErr)
	}
	return outcome, sendErr
}

func (s *Service) markSMSDeliveryPartUnknown(outcome messaging.SendOutcome, msg OutboundSMSMessage, result SMSPartResult, submitErr error) (messaging.SendOutcome, error) {
	outcome.DeliveryState = "unknown"
	errText := ErrSMSSubmitUnknown.Error()
	if submitErr != nil {
		errText = submitErr.Error()
	} else {
		submitErr = ErrSMSSubmitUnknown
	}
	if storeErr := s.applySMSDeliveryPartReport(msg, result, "unknown", 0, errText); storeErr != nil {
		submitErr = errors.Join(submitErr, storeErr)
	}
	return outcome, submitErr
}

func (s *Service) applySMSDeliveryPartReport(msg OutboundSMSMessage, result SMSPartResult, state string, rpCause int, errText string) error {
	if s == nil || s.store == nil {
		return nil
	}
	_, err := s.store.ApplySMSDeliveryPartReport(messaging.DeliveryPartReport{
		MessageID: msg.MessageID,
		PartNo:    msg.PartNo,
		CallID:    msg.CallID,
		DeviceID:  s.deviceID,
		RPMR:      msg.RPMR,
		State:     state,
		SIPCode:   result.SIPCode,
		RPCause:   rpCause,
		ErrorText: errText,
		At:        s.now(),
	})
	if err != nil {
		return fmt.Errorf("persist SMS delivery part %d: %w", msg.PartNo, err)
	}
	return nil
}

func smsDeliveryState(acked, total int) string {
	if total > 0 && acked == total {
		return "acked"
	}
	if acked > 0 {
		return "partial_ack"
	}
	return "pending"
}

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
