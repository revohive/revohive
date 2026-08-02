package ipsec3gpp

import (
	"context"
	"fmt"
	"net"

	"github.com/iniwex5/vowifi-go/engine/driver"
)

type PolicyConfig struct {
	LocalIP     net.IP
	RemoteIP    net.IP
	LocalPort   int
	RemotePort  int
	ClientOffer SecurityMechanism
	ServerOffer SecurityMechanism
	CK          []byte
	IK          []byte
	ReqID       int
	Mark        uint32
	Replay      int
}

type Policy struct {
	LocalIP     net.IP
	RemoteIP    net.IP
	LocalPort   int
	RemotePort  int
	ClientOffer SecurityMechanism
	ServerOffer SecurityMechanism
	AuthKey     []byte
	EncKey      []byte
	ReqID       int
	Mark        uint32
	Replay      int
	OutboundSPI uint32
	InboundSPI  uint32
}

func NewPolicy(cfg PolicyConfig) (Policy, error) {
	localIP, remoteIP, bits, err := normalizeIPPair(cfg.LocalIP, cfg.RemoteIP)
	if err != nil {
		return Policy{}, err
	}
	server := cfg.ServerOffer
	client := cfg.ClientOffer
	if server.SPIc == 0 {
		server.SPIc = client.SPIc
	}
	if server.PortC == 0 {
		server.PortC = firstPositive(client.PortC, cfg.LocalPort, 5060)
	}
	if server.PortS == 0 {
		server.PortS = firstPositive(cfg.RemotePort, 5060)
	}
	if server.SPIs == 0 {
		return Policy{}, fmt.Errorf("ipsec3gpp: Security-Server spi-s unavailable")
	}
	if server.SPIc == 0 {
		return Policy{}, fmt.Errorf("ipsec3gpp: Security-Server spi-c unavailable")
	}
	authKey, encKey, err := DeriveSecureChannelKeys(cfg.CK, cfg.IK, server.Alg, server.EAlg)
	if err != nil {
		return Policy{}, err
	}
	reqID := cfg.ReqID
	if reqID == 0 {
		reqID = int(server.SPIc)
	}
	if reqID == 0 {
		reqID = int(server.SPIs)
	}
	_ = bits
	return Policy{
		LocalIP:     localIP,
		RemoteIP:    remoteIP,
		LocalPort:   server.PortC,
		RemotePort:  server.PortS,
		ClientOffer: client,
		ServerOffer: server,
		AuthKey:     authKey,
		EncKey:      encKey,
		ReqID:       reqID,
		Mark:        cfg.Mark,
		Replay:      cfg.Replay,
		OutboundSPI: server.SPIs,
		InboundSPI:  server.SPIc,
	}, nil
}

func InstallPolicy(ctx context.Context, policy Policy, ops ...driver.XFRMOps) (func() error, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	states, policies, err := XFRMConfigs(policy)
	if err != nil {
		return nil, err
	}
	mgr := driver.NewXFRMManager(ops...)
	for _, state := range states {
		if err := mgr.AddSA(state); err != nil {
			_ = mgr.Cleanup()
			return nil, err
		}
	}
	for _, sp := range policies {
		if err := mgr.AddSP(sp); err != nil {
			_ = mgr.Cleanup()
			return nil, err
		}
	}
	return mgr.Cleanup, nil
}

func XFRMConfigs(policy Policy) ([]driver.XFRMSAConfig, []driver.XFRMSPConfig, error) {
	localIP, remoteIP, bits, err := normalizeIPPair(policy.LocalIP, policy.RemoteIP)
	if err != nil {
		return nil, nil, err
	}
	if policy.OutboundSPI == 0 || policy.InboundSPI == 0 {
		return nil, nil, fmt.Errorf("ipsec3gpp: policy SPI unavailable")
	}
	auth, err := xfrmAuthAlgo(policy.ServerOffer.Alg, policy.AuthKey)
	if err != nil {
		return nil, nil, err
	}
	crypt, err := xfrmCryptAlgo(policy.ServerOffer.EAlg, policy.EncKey)
	if err != nil {
		return nil, nil, err
	}
	localPort := firstPositive(policy.LocalPort, policy.ServerOffer.PortC, 5060)
	remotePort := firstPositive(policy.RemotePort, policy.ServerOffer.PortS, 5060)
	outSA := driver.XFRMSAConfig{
		Src:        cloneIP(localIP),
		Dst:        cloneIP(remoteIP),
		SPI:        policy.OutboundSPI,
		ReqID:      policy.ReqID,
		Mark:       policy.Mark,
		Mode:       "transport",
		Protocol:   "esp",
		Crypt:      crypt,
		Auth:       auth,
		EncKey:     cloneBytes(policy.EncKey),
		AuthKey:    cloneBytes(policy.AuthKey),
		Replay:     policy.Replay,
		LocalPort:  localPort,
		RemotePort: remotePort,
	}
	inSA := driver.XFRMSAConfig{
		Src:        cloneIP(remoteIP),
		Dst:        cloneIP(localIP),
		SPI:        policy.InboundSPI,
		ReqID:      policy.ReqID,
		Mark:       policy.Mark,
		Mode:       "transport",
		Protocol:   "esp",
		Crypt:      crypt,
		Auth:       auth,
		EncKey:     cloneBytes(policy.EncKey),
		AuthKey:    cloneBytes(policy.AuthKey),
		Replay:     policy.Replay,
		LocalPort:  remotePort,
		RemotePort: localPort,
	}
	localNet := ipNetForHost(localIP, bits)
	remoteNet := ipNetForHost(remoteIP, bits)
	outSP := driver.XFRMSPConfig{
		Src:        cloneIPNet(localNet),
		Dst:        cloneIPNet(remoteNet),
		Dir:        "out",
		Protocol:   "esp",
		ReqID:      policy.ReqID,
		Mark:       policy.Mark,
		Priority:   10,
		Mode:       "transport",
		TmplSrc:    cloneIP(localIP),
		TmplDst:    cloneIP(remoteIP),
		TmplSPI:    policy.OutboundSPI,
		LocalPort:  localPort,
		RemotePort: remotePort,
	}
	inSP := driver.XFRMSPConfig{
		Src:        cloneIPNet(remoteNet),
		Dst:        cloneIPNet(localNet),
		Dir:        "in",
		Protocol:   "esp",
		ReqID:      policy.ReqID,
		Mark:       policy.Mark,
		Priority:   10,
		Mode:       "transport",
		TmplSrc:    cloneIP(remoteIP),
		TmplDst:    cloneIP(localIP),
		TmplSPI:    policy.InboundSPI,
		LocalPort:  remotePort,
		RemotePort: localPort,
	}
	return []driver.XFRMSAConfig{inSA, outSA}, []driver.XFRMSPConfig{outSP, inSP}, nil
}

func xfrmAuthAlgo(alg string, key []byte) (*driver.XFRMAuthAlgo, error) {
	switch normalizeAuthAlg(alg) {
	case "hmac-md5-96":
		return &driver.XFRMAuthAlgo{Name: "hmac(md5)", KeyBits: len(key) * 8, TruncateBits: 96}, nil
	case "hmac-sha-1-96":
		return &driver.XFRMAuthAlgo{Name: "hmac(sha1)", KeyBits: len(key) * 8, TruncateBits: 96}, nil
	default:
		return nil, fmt.Errorf("ipsec3gpp: unsupported authentication algorithm %q", alg)
	}
}

func xfrmCryptAlgo(alg string, key []byte) (*driver.XFRMCryptAlgo, error) {
	switch normalizeEncAlg(alg) {
	case "null":
		return &driver.XFRMCryptAlgo{Name: "ecb(cipher_null)", KeyBits: 0}, nil
	case "aes-cbc":
		return &driver.XFRMCryptAlgo{Name: "cbc(aes)", KeyBits: len(key) * 8}, nil
	case "3des-cbc":
		return &driver.XFRMCryptAlgo{Name: "cbc(des3_ede)", KeyBits: len(key) * 8}, nil
	default:
		return nil, fmt.Errorf("ipsec3gpp: unsupported encryption algorithm %q", alg)
	}
}

func normalizeIPPair(local, remote net.IP) (net.IP, net.IP, int, error) {
	if local == nil || remote == nil {
		return nil, nil, 0, fmt.Errorf("ipsec3gpp: local/remote IP must not be nil")
	}
	if local4, remote4 := local.To4(), remote.To4(); local4 != nil && remote4 != nil {
		return cloneIP(local4), cloneIP(remote4), 32, nil
	}
	local16, remote16 := local.To16(), remote.To16()
	if local16 == nil || remote16 == nil || local.To4() != nil || remote.To4() != nil {
		return nil, nil, 0, fmt.Errorf("ipsec3gpp: local/remote IP family mismatch")
	}
	return cloneIP(local16), cloneIP(remote16), 128, nil
}

func ipNetForHost(ip net.IP, bits int) *net.IPNet {
	return &net.IPNet{IP: cloneIP(ip), Mask: net.CIDRMask(bits, bits)}
}

func firstPositive(values ...int) int {
	for _, v := range values {
		if v > 0 {
			return v
		}
	}
	return 0
}

func cloneIP(ip net.IP) net.IP {
	if len(ip) == 0 {
		return nil
	}
	out := make(net.IP, len(ip))
	copy(out, ip)
	return out
}

func cloneIPNet(n *net.IPNet) *net.IPNet {
	if n == nil {
		return nil
	}
	return &net.IPNet{IP: cloneIP(n.IP), Mask: append(net.IPMask(nil), n.Mask...)}
}

func cloneBytes(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
