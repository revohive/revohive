package sipkit

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/emiago/sipgo/sip"
)

type IMSRequestConfig struct {
	Method        sip.RequestMethod
	RequestURI    sip.Uri
	From          sip.Uri
	To            sip.Uri
	Contact       sip.Uri
	ContactParams sip.HeaderParams
	CallID        string
	FromTag       string
	CSeq          uint32
	LocalHost     string
	LocalPort     int
	Branch        string
	Transport     string
	Headers       []Header
	Body          []byte
}

type Header struct {
	Name  string
	Value string
}

func BuildIMSRequest(cfg IMSRequestConfig) (*sip.Request, error) {
	if cfg.Method == "" {
		return nil, fmt.Errorf("IMS SIP method is empty")
	}
	if strings.TrimSpace(cfg.RequestURI.Host) == "" {
		return nil, fmt.Errorf("IMS request URI host is empty")
	}
	if strings.TrimSpace(cfg.From.Host) == "" {
		return nil, fmt.Errorf("IMS From host is empty")
	}
	if strings.TrimSpace(cfg.To.Host) == "" {
		return nil, fmt.Errorf("IMS To host is empty")
	}

	req := sip.NewRequest(cfg.Method, cfg.RequestURI)
	transport := strings.ToUpper(strings.TrimSpace(cfg.Transport))
	if transport == "" {
		transport = "UDP"
	}
	req.SetTransport(transport)

	host := strings.TrimSpace(cfg.LocalHost)
	if host == "" {
		host = "0.0.0.0"
	}
	port := cfg.LocalPort
	if port <= 0 {
		port = 5060
	}
	branch := strings.TrimSpace(cfg.Branch)
	if branch == "" {
		branch = newBranch()
	}
	viaParams := sip.NewParams()
	viaParams.Add("branch", branch)
	viaParams.Add("rport", "")
	req.AppendHeader(&sip.ViaHeader{
		ProtocolName:    "SIP",
		ProtocolVersion: "2.0",
		Transport:       transport,
		Host:            host,
		Port:            port,
		Params:          viaParams,
	})

	maxForwards := sip.MaxForwardsHeader(70)
	req.AppendHeader(&maxForwards)
	fromTag := strings.TrimSpace(cfg.FromTag)
	if fromTag == "" {
		fromTag = newTag()
	}
	fromParams := sip.NewParams()
	fromParams.Add("tag", fromTag)
	req.AppendHeader(&sip.FromHeader{Address: cfg.From, Params: fromParams})
	req.AppendHeader(&sip.ToHeader{Address: cfg.To})

	callID := strings.TrimSpace(cfg.CallID)
	if callID == "" {
		callID = newCallID(host)
	}
	callIDHeader := sip.CallIDHeader(callID)
	req.AppendHeader(&callIDHeader)

	cseq := cfg.CSeq
	if cseq == 0 {
		cseq = 1
	}
	req.AppendHeader(&sip.CSeqHeader{SeqNo: cseq, MethodName: cfg.Method})

	if strings.TrimSpace(cfg.Contact.Host) != "" {
		req.AppendHeader(&sip.ContactHeader{Address: cfg.Contact, Params: cfg.ContactParams})
	}
	for _, h := range cfg.Headers {
		name := strings.TrimSpace(h.Name)
		if name == "" {
			continue
		}
		req.AppendHeader(sip.NewHeader(name, strings.TrimSpace(h.Value)))
	}
	req.SetBody(cfg.Body)
	return req, nil
}

func SIPURI(user, host string) sip.Uri {
	return sip.Uri{
		Scheme: "sip",
		User:   strings.TrimSpace(user),
		Host:   strings.TrimSpace(host),
	}
}

func IMSIPrivateIdentity(imsi, domain string) string {
	imsi = strings.TrimSpace(imsi)
	domain = strings.TrimSpace(domain)
	if imsi == "" || domain == "" {
		return ""
	}
	return imsi + "@" + domain
}

func RouteURI(host string, port int, transport string) sip.Uri {
	uri := SIPURI("", host)
	uri.Port = port
	params := sip.NewParams()
	params.Add("lr", "")
	if tp := strings.ToLower(strings.TrimSpace(transport)); tp != "" {
		params.Add("transport", tp)
	}
	uri.UriParams = params
	return uri
}

func HostPort(host string, port int) string {
	host = strings.TrimSpace(host)
	if port <= 0 {
		return host
	}
	if strings.Contains(host, ":") && net.ParseIP(host) != nil {
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func newBranch() string {
	return "z9hG4bK-" + randomHex(8)
}

func newTag() string {
	return randomHex(8)
}

// NewTag returns a random SIP From-tag value.
func NewTag() string {
	return newTag()
}

func newCallID(host string) string {
	if h := strings.TrimSpace(host); h != "" {
		return randomHex(12) + "@" + h
	}
	return randomHex(12)
}

// NewCallID returns a random SIP Call-ID scoped to host when provided.
func NewCallID(host string) string {
	return newCallID(host)
}

func randomHex(n int) string {
	if n <= 0 {
		n = 8
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err == nil {
		return hex.EncodeToString(b)
	}
	return "00000000"
}
