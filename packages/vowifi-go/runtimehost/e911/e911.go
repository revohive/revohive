package e911

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/iniwex5/vowifi-go/runtimehost/carrier"
	"github.com/iniwex5/vowifi-go/simauth"
)

var (
	ErrUnsupportedProvider     = errors.New("unsupported e911 provider")
	ErrChallengeNotImplemented = errors.New("e911 challenge not implemented")
	ErrWebsheetUnavailable     = errors.New("e911 websheet unavailable")
)

type Identity struct {
	IMSI        string
	IMEI        string
	MCC         string
	MNC         string
	SIPUsername string
	DisplayName string
	CachedToken string
}

type Request struct {
	Carrier     carrier.EffectiveCarrierConfig
	Identity    Identity
	AKAProvider simauth.AKAProvider
	Client      HTTPClient
	Trace       TraceSink
}

type WebsheetRequest struct {
	URL         string
	UserData    string
	ContentType string
	Title       string
}

type HeaderPair struct {
	Key   string
	Value string
}

type HTTPRequest struct {
	Method  string
	URL     string
	Headers []HeaderPair
	Body    []byte
}

type HTTPResponse struct {
	StatusCode int
	Headers    []HeaderPair
	Body       []byte
}

type HTTPClient interface {
	Do(req *HTTPRequest) (*HTTPResponse, error)
}

type TraceSink interface {
	Request(req *HTTPRequest)
	Response(req *HTTPRequest, resp *HTTPResponse)
	Error(req *HTTPRequest, err error)
}

func StartEmergencyAddressUpdate(ctx context.Context, req Request) (WebsheetRequest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return WebsheetRequest{}, err
	}
	provider := strings.ToLower(strings.TrimSpace(req.Carrier.E911.Provider))
	switch provider {
	case "att_entitlement", "t-mobile_entitlement":
		return WebsheetRequest{}, ErrChallengeNotImplemented
	case "":
		return WebsheetRequest{}, ErrUnsupportedProvider
	default:
		return WebsheetRequest{}, ErrUnsupportedProvider
	}
}

func NewDefaultHTTPClient() HTTPClient {
	return defaultHTTPClient{client: &http.Client{Timeout: 20 * time.Second}}
}

type defaultHTTPClient struct {
	client *http.Client
}

func (c defaultHTTPClient) Do(req *HTTPRequest) (*HTTPResponse, error) {
	if req == nil {
		return nil, errors.New("nil e911 http request")
	}
	method := strings.TrimSpace(req.Method)
	if method == "" {
		method = http.MethodGet
	}
	httpReq, err := http.NewRequest(method, req.URL, bytes.NewReader(req.Body))
	if err != nil {
		return nil, err
	}
	for _, h := range req.Headers {
		if strings.TrimSpace(h.Key) != "" {
			httpReq.Header.Add(h.Key, h.Value)
		}
	}
	client := c.client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	headers := make([]HeaderPair, 0, len(resp.Header))
	for k, vals := range resp.Header {
		for _, v := range vals {
			headers = append(headers, HeaderPair{Key: k, Value: v})
		}
	}
	return &HTTPResponse{StatusCode: resp.StatusCode, Headers: headers, Body: body}, nil
}
