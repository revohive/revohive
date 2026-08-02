package ims

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/iniwex5/vowifi-go/internal/sipkit"
	"github.com/iniwex5/vowifi-go/runtimehost/eventhost"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	swusim "github.com/iniwex5/vowifi-go/simauth"
	"go.uber.org/zap"
)

var (
	ErrNotRegistered       = errors.New("IMS service is not registered")
	ErrNoTransport         = errors.New("IMS SMS transport unavailable")
	ErrNoSIPTransport      = sipkit.ErrTransportUnavailable
	ErrNoAKAProvider       = errors.New("IMS AKA provider unavailable")
	ErrSMSCUnavailable     = errors.New("SMSC is not configured")
	ErrSubmitReportTimeout = errors.New("submit-report timeout")
	ErrSIPRequestNotSent   = sipkit.ErrRequestNotSent
	ErrSMSSubmitUnknown    = errors.New("IMS SMS submit outcome is unknown")
)

func sipRequestNotSent(err error) error {
	return sipkit.RequestNotSent(err)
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

type SIPInboundHandler = func(context.Context, *sip.Request) (*sip.Response, error)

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
	serviceIdentity
	serviceDependencies
	sipProfile
	registrationRuntime
	serviceLifecycle
	smsRuntime
}

type serviceIdentity struct {
	deviceID    string
	traceID     string
	imsi        string
	smsc        string
	domain      string
	privateID   string
	publicID    string
	mcc         string
	mnc         string
	imei        string
	deviceModel string
}

type serviceDependencies struct {
	store    messaging.DeliveryStore
	dispatch eventhost.Dispatcher
	smsTx    SMSTransport
	sipTx    SIPTransport
	sim      swusim.AKAProvider
	logger   *zap.Logger
	now      func() time.Time
	newID    func() string
}

type sipProfile struct {
	localHost                 string
	localPort                 int
	transport                 string
	userAgent                 string
	routeSet                  []string
	pani                      string
	icsiRef                   string
	smsRoutingMethod          string
	smsRoutingGW              string
	supportedHeader           string
	allowHeader               string
	contactAccessType         string
	contactUserMode           string
	contactUser               string
	contactParamOrder         []string
	expiresSeconds            int
	registerRouteMode         string
	includePANIAuthenticated  bool
	secAgreeMode              string
	usePlainDigestPlaceholder bool
	strictSecurityServerOffer bool
	securityClient            []SecurityMechanism
	securityClientSPI         uint32
	securityClientSPIs        uint32
	securityClientPort        int
	securityClientPortS       int
}

type registrationRuntime struct {
	registerMinExpires          atomic.Int64
	registerCallID              string
	registerFromTag             string
	registerCSeq                uint32
	registerAuthMu              sync.RWMutex
	registerAuthorization       string
	registerAuthorizationProxy  bool
	securityVerifyHeader        string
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
	registerErrorHandler        func(error)
	reconnectHandler            func(string)
	sipCSeq                     atomic.Uint32
	registrationRecoveryPending atomic.Bool
	registerMu                  sync.Mutex
	registrationMu              sync.RWMutex
	registration                registrationState
	lifecycleWake               chan struct{}
	sipKeepaliveMu              sync.RWMutex
	sipKeepalivePolicy          sipKeepalivePolicy
	sipKeepaliveWake            chan struct{}
}

type serviceLifecycle struct {
	closing             atomic.Bool
	reconnectTriggering atomic.Bool
	startMu             sync.Mutex
	runCtx              context.Context
	cancel              context.CancelFunc
	inboundCancel       context.CancelFunc
	businessCtx         context.Context
	businessCancel      context.CancelFunc
	done                chan struct{}
	closeOnce           sync.Once
	closeDone           chan struct{}
	closeErr            error
}

type smsRuntime struct {
	submitReportTimeout    time.Duration
	smsSendMu              sync.Mutex
	rpAckMu                sync.Mutex
	rpAckStopped           bool
	rpAckJobs              sync.WaitGroup
	rpAckRetryDelays       []time.Duration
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
	mtSMSSeenMu            sync.Mutex
	mtSMSSeen              map[string]time.Time
	mtSMSDedupHit          atomic.Int64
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
		serviceIdentity: serviceIdentity{
			deviceID:    strings.TrimSpace(cfg.DeviceID),
			traceID:     strings.TrimSpace(cfg.TraceID),
			imsi:        strings.TrimSpace(cfg.IMSI),
			smsc:        strings.TrimSpace(cfg.SMSC),
			domain:      strings.TrimSpace(sipCfg.Domain),
			privateID:   strings.TrimSpace(sipCfg.PrivateIdentity),
			publicID:    strings.TrimSpace(sipCfg.PublicIdentity),
			mcc:         strings.TrimSpace(sipCfg.MCC),
			mnc:         strings.TrimSpace(sipCfg.MNC),
			imei:        strings.TrimSpace(sipCfg.IMEI),
			deviceModel: strings.TrimSpace(sipCfg.DeviceModel),
		},
		serviceDependencies: serviceDependencies{
			store:    cfg.DeliveryStore,
			dispatch: cfg.Dispatch,
			smsTx:    cfg.SMSTransport,
			sipTx:    cfg.SIPTransport,
			sim:      cfg.SIM,
			logger:   logger,
			now:      now,
			newID:    newID,
		},
		sipProfile: sipProfile{
			localHost:                 localHost,
			localPort:                 sipCfg.LocalPort,
			transport:                 strings.TrimSpace(sipCfg.Transport),
			userAgent:                 userAgent,
			routeSet:                  routeSet,
			pani:                      strings.TrimSpace(sipCfg.PAccessNetworkInfo),
			icsiRef:                   strings.TrimSpace(sipCfg.ICSIRef),
			smsRoutingMethod:          sipCfg.SMSRoutingMethod,
			smsRoutingGW:              sipCfg.SMSRoutingGW,
			supportedHeader:           strings.TrimSpace(sipCfg.SupportedHeader),
			allowHeader:               strings.TrimSpace(sipCfg.AllowHeader),
			contactAccessType:         strings.TrimSpace(sipCfg.ContactAccessType),
			contactUserMode:           strings.TrimSpace(sipCfg.ContactUserMode),
			contactUser:               contactUser,
			contactParamOrder:         append([]string(nil), sipCfg.ContactParamOrder...),
			expiresSeconds:            sipCfg.ExpiresSeconds,
			registerRouteMode:         strings.TrimSpace(sipCfg.RegisterRouteMode),
			includePANIAuthenticated:  sipCfg.IncludePANIAuthenticated,
			secAgreeMode:              strings.TrimSpace(sipCfg.SecAgreeMode),
			usePlainDigestPlaceholder: sipCfg.UsePlainDigestPlaceholder,
			strictSecurityServerOffer: sipCfg.StrictSecurityServerOffer != nil && *sipCfg.StrictSecurityServerOffer,
			securityClient:            append([]SecurityMechanism(nil), sipCfg.SecurityClientMechanisms...),
			securityClientSPI:         sipCfg.SecurityClientSPI,
			securityClientSPIs:        sipCfg.SecurityClientSPIs,
			securityClientPort:        sipCfg.SecurityClientPort,
			securityClientPortS:       sipCfg.SecurityClientPortS,
		},
		registrationRuntime: registrationRuntime{
			registerCallID:              sipkit.NewCallID(localHost),
			registerFromTag:             sipkit.NewTag(),
			remoteAddr:                  remoteAddr,
			registrarCandidates:         registrarCandidates,
			registrarUnavailableUntil:   make(map[string]time.Time),
			autoRegisterRoute:           autoRegisterRoute,
			enableInitialRejectFallback: sipCfg.EnableInitialRejectFallback,
			registerPolicy:              cloneRegisterPolicy(sipCfg.RegisterPolicy),
			ipsec3gppInstaller:          cfg.IPSec3GPPInstaller,
			registerRetryInterval:       cfg.RegisterRetryInterval,
			registrationRecoveryDelay:   recoveryDelay,
			deregisterTimeout:           cfg.DeregisterTimeout,
			registerErrorHandler:        cfg.RegisterErrorHandler,
			reconnectHandler:            cfg.ReconnectHandler,
			lifecycleWake:               make(chan struct{}, 1),
			sipKeepaliveWake:            make(chan struct{}, 1),
		},
		serviceLifecycle: serviceLifecycle{
			businessCtx:    businessCtx,
			businessCancel: businessCancel,
			closeDone:      make(chan struct{}),
		},
		smsRuntime: smsRuntime{
			submitReportTimeout: submitReportTimeout,
			rpAckRetryDelays:    defaultRPAckRetryDelays(),
		},
	}
}
