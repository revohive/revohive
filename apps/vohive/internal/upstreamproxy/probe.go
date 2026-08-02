package upstreamproxy

import (
	"context"
	"fmt"
	"strings"
	"time"

	proxytransport "github.com/iniwex5/vowifi-go/transport/socks5"
)

const (
	ProbeStageTCPConnect   = "tcp_connect"
	ProbeStageHandshake    = "socks5_handshake"
	ProbeStageUDPAssociate = "udp_associate"
	ProbeStageDNS          = "proxy_dns"
	ProbeStageOK           = "ok"
	probeDNSName           = "example.com"
)

type ProbeConfig struct {
	ProxyAddr  string
	Username   string
	Password   string
	DNSServers []string
	Timeout    time.Duration
}

type ProbeResult struct {
	ProxyAddr      string   `json:"proxy_addr"`
	Stage          string   `json:"stage"`
	Reachable      bool     `json:"reachable"`
	HandshakeOK    bool     `json:"handshake_ok"`
	UDPAssociateOK bool     `json:"udp_associate_ok"`
	DNSOK          bool     `json:"dns_ok"`
	AuthMethod     string   `json:"auth_method,omitempty"`
	RelayAddr      string   `json:"relay_addr,omitempty"`
	DNSServers     []string `json:"dns_servers,omitempty"`
	DNSServer      string   `json:"dns_server,omitempty"`
	ResolvedIP     string   `json:"resolved_ip,omitempty"`
	DurationMS     int64    `json:"duration_ms"`
	Diagnosis      string   `json:"diagnosis,omitempty"`
	Hint           string   `json:"hint,omitempty"`
	Error          string   `json:"error,omitempty"`
}

func NormalizeDNSServers(raw []string) ([]string, error) {
	return proxytransport.DNSServerStrings(raw)
}

func (r ProbeResult) OK() bool {
	return r.Reachable && r.HandshakeOK && r.UDPAssociateOK && r.DNSOK
}

func (r ProbeResult) FailureSummary() string {
	if r.OK() {
		return "前置代理探测通过"
	}

	parts := make([]string, 0, 3)
	if strings.TrimSpace(r.Diagnosis) != "" {
		parts = append(parts, r.Diagnosis)
	}
	if strings.TrimSpace(r.Hint) != "" {
		parts = append(parts, "建议: "+r.Hint)
	}
	if strings.TrimSpace(r.Error) != "" {
		parts = append(parts, "细节: "+r.Error)
	}
	return strings.Join(parts, "；")
}

// ProbeSOCKS5 validates the exact data path used by VoWiFi: TCP control
// negotiation, UDP ASSOCIATE, a UDP datagram through the relay, and DNS over
// that association. Merely accepting UDP ASSOCIATE is not considered healthy.
func ProbeSOCKS5(ctx context.Context, cfg ProbeConfig) (ProbeResult, error) {
	startedAt := time.Now()
	result := ProbeResult{
		ProxyAddr: strings.TrimSpace(cfg.ProxyAddr),
		Stage:     ProbeStageTCPConnect,
	}
	if result.ProxyAddr == "" {
		err := fmt.Errorf("empty proxy addr")
		result.Error = err.Error()
		return finalizeProbeResult(result, startedAt), err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dnsServers, err := NormalizeDNSServers(cfg.DNSServers)
	if err != nil {
		result.Stage = ProbeStageDNS
		result.Error = err.Error()
		return finalizeProbeResult(result, startedAt), err
	}
	result.DNSServers = dnsServers

	association, err := proxytransport.DialUDP(probeCtx, proxytransport.Config{
		Addr:        result.ProxyAddr,
		Username:    cfg.Username,
		Password:    cfg.Password,
		DialTimeout: timeout,
	})
	if err != nil {
		applyAssociationFailure(&result, err)
		result.Error = err.Error()
		return finalizeProbeResult(result, startedAt), err
	}
	defer association.Close()

	result.Reachable = true
	result.HandshakeOK = true
	result.UDPAssociateOK = true
	result.AuthMethod = association.AuthenticationMethod()
	if relay := association.RelayAddr(); relay != nil {
		result.RelayAddr = relay.String()
	}

	result.Stage = ProbeStageDNS
	resolved, err := proxytransport.Resolve(probeCtx, association, probeDNSName, dnsServers)
	if err != nil {
		result.Error = err.Error()
		return finalizeProbeResult(result, startedAt), err
	}
	result.DNSOK = true
	result.DNSServer = resolved.Server.String()
	result.ResolvedIP = resolved.IP.String()
	result.Stage = ProbeStageOK
	return finalizeProbeResult(result, startedAt), nil
}

func applyAssociationFailure(result *ProbeResult, err error) {
	if result == nil {
		return
	}
	switch proxytransport.ErrorStage(err) {
	case proxytransport.StageTCPConnect:
		result.Stage = ProbeStageTCPConnect
	case proxytransport.StageHandshake, proxytransport.StageAuth:
		result.Stage = ProbeStageHandshake
		result.Reachable = true
	case proxytransport.StageUDPAssociate:
		result.Stage = ProbeStageUDPAssociate
		result.Reachable = true
		result.HandshakeOK = true
	default:
		result.Stage = ProbeStageUDPAssociate
	}
}

func finalizeProbeResult(result ProbeResult, startedAt time.Time) ProbeResult {
	result.DurationMS = time.Since(startedAt).Milliseconds()
	annotateProbeResult(&result)
	return result
}

func annotateProbeResult(result *ProbeResult) {
	if result == nil {
		return
	}
	if result.OK() {
		result.Diagnosis = "代理支持 SOCKS5 UDP Associate，且 DNS UDP 数据可经代理往返"
		return
	}

	errText := strings.ToLower(strings.TrimSpace(result.Error))
	switch result.Stage {
	case ProbeStageTCPConnect:
		result.Diagnosis = "无法与代理建立 TCP 连接"
		if strings.Contains(errText, "connection refused") {
			result.Hint = "代理地址可达，但目标端口没有监听 SOCKS5 服务"
		} else {
			result.Hint = "检查代理地址、端口、防火墙或 ACL"
		}
	case ProbeStageHandshake:
		if strings.Contains(errText, "authentication") || strings.Contains(errText, "鉴权") {
			result.Diagnosis = "SOCKS5 认证失败"
			result.Hint = "检查代理认证方式、用户名和密码"
		} else {
			result.Diagnosis = "SOCKS5 握手失败"
			result.Hint = "确认目标端口提供标准 SOCKS5 服务"
		}
	case ProbeStageUDPAssociate:
		result.Diagnosis = "SOCKS5 UDP Associate 失败"
		result.Hint = "确认代理已开启 UDP relay，并允许当前来源使用"
	case ProbeStageDNS:
		if !result.UDPAssociateOK {
			result.Diagnosis = "代理 DNS 配置无效"
			result.Hint = "DNS 必须使用 IP 字面量，可选端口，且最多配置 4 个"
		} else {
			result.Diagnosis = "代理 UDP 关联已建立，但 DNS 无法经代理完成解析"
			result.Hint = "检查 DNS 地址、代理 UDP 出站策略及 DNS 服务器的 53/UDP 可达性"
		}
	default:
		result.Diagnosis = "前置代理探测失败"
		result.Hint = "检查代理协议、认证和 UDP 转发能力"
	}
}
