package driver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/iniwex5/netlink"
	"github.com/iniwex5/netlink/nl"
	"github.com/songgao/water"
)

type NetToolError struct {
	Op  string
	Err error
}

func (e *NetToolError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err == nil {
		return e.Op
	}
	if e.Op == "" {
		return e.Err.Error()
	}
	return e.Op + ": " + e.Err.Error()
}

func (e *NetToolError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

type XFRMCryptAlgo struct {
	Name    string
	KeyBits int
}

type XFRMAuthAlgo struct {
	Name         string
	KeyBits      int
	TruncateBits int
}

type XFRMAeadAlgo struct {
	Name    string
	KeyBits int
	ICVBits int
}

type TUNDevice struct {
	ifce *water.Interface
	name string
}

func NewTUNDevice(name string) (*TUNDevice, error) {
	if name != "" {
		deleteLinkIfExists(name)
	}
	cfg := water.Config{DeviceType: water.TUN}
	cfg.Name = name
	ifce, err := water.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("create TUN device: %w", err)
	}
	return &TUNDevice{ifce: ifce, name: ifce.Name()}, nil
}

func (d *TUNDevice) Read(p []byte) (int, error) {
	if d == nil || d.ifce == nil {
		return 0, errors.New("nil TUN device")
	}
	return d.ifce.Read(p)
}

func (d *TUNDevice) Write(p []byte) (int, error) {
	if d == nil || d.ifce == nil {
		return 0, errors.New("nil TUN device")
	}
	return d.ifce.Write(p)
}

func (d *TUNDevice) Close() error {
	if d == nil || d.ifce == nil {
		return nil
	}
	return d.ifce.Close()
}

func (d *TUNDevice) DeviceName() string {
	if d == nil {
		return ""
	}
	return d.name
}

type XFRMSAConfig struct {
	Src        net.IP
	Dst        net.IP
	SPI        uint32
	ReqID      int
	IfID       int
	Mark       uint32
	OutputMark uint32
	Mode       string
	Protocol   string
	Crypt      *XFRMCryptAlgo
	Auth       *XFRMAuthAlgo
	Aead       *XFRMAeadAlgo
	EncKey     []byte
	AuthKey    []byte
	Replay     int
	LocalPort  int
	RemotePort int
}

type XFRMSPConfig struct {
	Src        *net.IPNet
	Dst        *net.IPNet
	Dir        string
	Protocol   string
	ReqID      int
	IfID       int
	Mark       uint32
	Priority   int
	Mode       string
	TmplSrc    net.IP
	TmplDst    net.IP
	TmplSPI    uint32
	LocalPort  int
	RemotePort int
}

type LinkConfig struct {
	Name      string
	MTU       int
	Addresses []*net.IPNet
	Routes    []*net.IPNet
}

type LinkConfigurator interface {
	ConfigureLink(LinkConfig) (func() error, error)
}

type XFRMExpireEvent struct {
	SPI  uint32
	Src  net.IP
	Dst  net.IP
	Hard bool
}

type XFRMExpireMonitor interface {
	MonitorXFRMExpires(context.Context) (<-chan XFRMExpireEvent, <-chan error, error)
}

type NetTools struct{}

func (NetTools) ConfigureLink(cfg LinkConfig) (func() error, error) {
	if cfg.Name == "" {
		return nil, errors.New("link name unavailable")
	}
	link, err := netlink.LinkByName(cfg.Name)
	if err != nil {
		return nil, err
	}
	if cfg.MTU > 0 {
		if err := netlink.LinkSetMTU(link, cfg.MTU); err != nil {
			return nil, err
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return nil, err
	}

	var undos []func() error
	for _, ipNet := range cfg.Addresses {
		if ipNet == nil {
			continue
		}
		addr := &netlink.Addr{IPNet: cloneIPNet(ipNet)}
		if err := netlink.AddrAdd(link, addr); err != nil {
			runCleanup(undos)
			return nil, err
		}
		undos = append(undos, func() error { return netlink.AddrDel(link, addr) })
	}
	for _, dst := range cfg.Routes {
		if dst == nil {
			continue
		}
		route := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: cloneIPNet(dst)}
		if err := netlink.RouteAdd(route); err != nil {
			runCleanup(undos)
			return nil, err
		}
		undos = append(undos, func() error { return netlink.RouteDel(route) })
	}
	return func() error {
		return runCleanup(undos)
	}, nil
}

func (NetTools) MonitorXFRMExpires(ctx context.Context) (<-chan XFRMExpireEvent, <-chan error, error) {
	return MonitorXFRMExpires(ctx)
}

func MonitorXFRMExpires(ctx context.Context) (<-chan XFRMExpireEvent, <-chan error, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	raw := make(chan netlink.XfrmMsg)
	done := make(chan struct{})
	errc := make(chan error, 1)
	if err := netlink.XfrmMonitor(raw, done, errc, nl.XFRM_MSG_EXPIRE); err != nil {
		close(done)
		return nil, nil, err
	}
	events := make(chan XFRMExpireEvent, 8)
	outErr := make(chan error, 1)
	go func() {
		<-ctx.Done()
		close(done)
	}()
	go func() {
		defer close(events)
		defer close(outErr)
		for {
			select {
			case msg, ok := <-raw:
				if !ok {
					return
				}
				exp, ok := msg.(*netlink.XfrmMsgExpire)
				if !ok || exp.XfrmState == nil {
					continue
				}
				events <- XFRMExpireEvent{
					SPI:  uint32(exp.XfrmState.Spi),
					Src:  cloneIP(exp.XfrmState.Src),
					Dst:  cloneIP(exp.XfrmState.Dst),
					Hard: exp.Hard,
				}
			case err, ok := <-errc:
				if !ok || err == nil {
					continue
				}
				select {
				case outErr <- err:
				default:
				}
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	return events, outErr, nil
}

type XFRMOps interface {
	AddSA(XFRMSAConfig) error
	DelSA(XFRMSAConfig) error
	AddSP(XFRMSPConfig) error
	DelSP(XFRMSPConfig) error
	AddXFRMInterface(name string, ifID int, parent string) error
	DelXFRMInterface(name string) error
	FlushAll() error
}

type XFRMManager struct {
	mu    sync.Mutex
	ops   XFRMOps
	undos []func() error
}

func NewXFRMManager(overrides ...XFRMOps) *XFRMManager {
	var ops XFRMOps
	if len(overrides) > 0 {
		ops = overrides[0]
	}
	if ops == nil {
		ops = netlinkXFRMOps{}
	}
	return &XFRMManager{ops: ops}
}

func (m *XFRMManager) AddSA(cfg XFRMSAConfig) error {
	if m == nil {
		return errors.New("nil XFRM manager")
	}
	if err := validateSAConfig(cfg); err != nil {
		return err
	}
	if err := m.ops.AddSA(cfg); err != nil {
		return wrapErr("xfrm add state", err)
	}
	m.pushUndo(func() error { return m.ops.DelSA(cfg) })
	return nil
}

func (m *XFRMManager) DelSA(cfg XFRMSAConfig) error {
	if m == nil {
		return errors.New("nil XFRM manager")
	}
	if err := m.ops.DelSA(cfg); err != nil {
		return wrapErr("xfrm del state", err)
	}
	return nil
}

func (m *XFRMManager) AddSP(cfg XFRMSPConfig) error {
	if m == nil {
		return errors.New("nil XFRM manager")
	}
	if err := validateSPConfig(cfg); err != nil {
		return err
	}
	if err := m.ops.AddSP(cfg); err != nil {
		return wrapErr("xfrm add policy", err)
	}
	m.pushUndo(func() error { return m.ops.DelSP(cfg) })
	return nil
}

func (m *XFRMManager) DelSP(cfg XFRMSPConfig) error {
	if m == nil {
		return errors.New("nil XFRM manager")
	}
	if err := m.ops.DelSP(cfg); err != nil {
		return wrapErr("xfrm del policy", err)
	}
	return nil
}

func (m *XFRMManager) AddXFRMInterface(name string, ifID int, parent string) error {
	if m == nil {
		return errors.New("nil XFRM manager")
	}
	if name == "" {
		return errors.New("xfrm interface name unavailable")
	}
	if ifID == 0 {
		return errors.New("xfrm interface id unavailable")
	}
	if err := m.ops.AddXFRMInterface(name, ifID, parent); err != nil {
		return wrapErr("xfrm add interface", err)
	}
	m.pushUndo(func() error { return m.ops.DelXFRMInterface(name) })
	return nil
}

func (m *XFRMManager) DelXFRMInterface(name string) error {
	if m == nil {
		return errors.New("nil XFRM manager")
	}
	if err := m.ops.DelXFRMInterface(name); err != nil {
		return wrapErr("xfrm del interface", err)
	}
	return nil
}

func (m *XFRMManager) FlushAll() error {
	if m == nil {
		return errors.New("nil XFRM manager")
	}
	if err := m.ops.FlushAll(); err != nil {
		return wrapErr("xfrm flush", err)
	}
	return nil
}

func (m *XFRMManager) Cleanup() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	undos := append([]func() error(nil), m.undos...)
	m.undos = nil
	m.mu.Unlock()
	var firstErr error
	for i := len(undos) - 1; i >= 0; i-- {
		if err := undos[i](); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *XFRMManager) UndoFuncs() []func() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]func() error(nil), m.undos...)
}

func (m *XFRMManager) UpdateSA(oldCfg, newCfg XFRMSAConfig) error {
	if err := m.DelSA(oldCfg); err != nil {
		return err
	}
	return m.AddSA(newCfg)
}

func (m *XFRMManager) UpdateSP(oldCfg, newCfg XFRMSPConfig) error {
	if err := m.DelSP(oldCfg); err != nil {
		return err
	}
	return m.AddSP(newCfg)
}

func (m *XFRMManager) pushUndo(fn func() error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.undos = append(m.undos, fn)
}

func IKEv2AlgToXFRMCrypt(id uint16, keyBits int) (*XFRMCryptAlgo, error) {
	if keyBits == 0 {
		keyBits = 128
	}
	switch id {
	case 2:
		return &XFRMCryptAlgo{Name: "cbc(des)", KeyBits: 64}, nil
	case 3:
		return &XFRMCryptAlgo{Name: "cbc(des3_ede)", KeyBits: 192}, nil
	case 12:
		return &XFRMCryptAlgo{Name: "cbc(aes)", KeyBits: keyBits}, nil
	case 13:
		return &XFRMCryptAlgo{Name: "rfc3686(ctr(aes))", KeyBits: keyBits}, nil
	default:
		return nil, fmt.Errorf("unsupported XFRM crypt algorithm %d", id)
	}
}

func IKEv2AlgToXFRMAuth(id uint16) (*XFRMAuthAlgo, error) {
	switch id {
	case 1:
		return &XFRMAuthAlgo{Name: "hmac(md5)", KeyBits: 128, TruncateBits: 96}, nil
	case 2:
		return &XFRMAuthAlgo{Name: "hmac(sha1)", KeyBits: 160, TruncateBits: 96}, nil
	case 12:
		return &XFRMAuthAlgo{Name: "hmac(sha256)", KeyBits: 256, TruncateBits: 128}, nil
	case 13:
		return &XFRMAuthAlgo{Name: "hmac(sha384)", KeyBits: 384, TruncateBits: 192}, nil
	case 14:
		return &XFRMAuthAlgo{Name: "hmac(sha512)", KeyBits: 512, TruncateBits: 256}, nil
	default:
		return nil, fmt.Errorf("unsupported XFRM auth algorithm %d", id)
	}
}

func IKEv2AlgToXFRMAead(id uint16, keyBits int) (*XFRMAeadAlgo, error) {
	if keyBits == 0 {
		keyBits = 128
	}
	switch id {
	case 14:
		return &XFRMAeadAlgo{Name: "rfc4309(ccm(aes))", KeyBits: keyBits + 24, ICVBits: 64}, nil
	case 15:
		return &XFRMAeadAlgo{Name: "rfc4309(ccm(aes))", KeyBits: keyBits + 24, ICVBits: 96}, nil
	case 16:
		return &XFRMAeadAlgo{Name: "rfc4309(ccm(aes))", KeyBits: keyBits + 24, ICVBits: 128}, nil
	case 18:
		return &XFRMAeadAlgo{Name: "rfc4106(gcm(aes))", KeyBits: keyBits + 32, ICVBits: 64}, nil
	case 19:
		return &XFRMAeadAlgo{Name: "rfc4106(gcm(aes))", KeyBits: keyBits + 32, ICVBits: 96}, nil
	case 20:
		return &XFRMAeadAlgo{Name: "rfc4106(gcm(aes))", KeyBits: keyBits + 32, ICVBits: 128}, nil
	default:
		return nil, fmt.Errorf("unsupported AEAD algorithm %d", id)
	}
}

func IsAEADAlgorithm(id uint16) bool {
	switch id {
	case 14, 15, 16, 18, 19, 20:
		return true
	default:
		return false
	}
}

func validateSAConfig(cfg XFRMSAConfig) error {
	if cfg.SPI == 0 {
		return errors.New("xfrm SA SPI unavailable")
	}
	if len(cfg.Src) == 0 || len(cfg.Dst) == 0 {
		return errors.New("xfrm SA outer address unavailable")
	}
	if cfg.Aead == nil && (cfg.Crypt == nil || cfg.Auth == nil) {
		return errors.New("xfrm SA algorithm unavailable")
	}
	return nil
}

func validateSPConfig(cfg XFRMSPConfig) error {
	if cfg.Src == nil || cfg.Dst == nil {
		return errors.New("xfrm policy selector unavailable")
	}
	if cfg.Dir == "" {
		return errors.New("xfrm policy direction unavailable")
	}
	return nil
}

func wrapErr(op string, err error) error {
	if err == nil {
		return nil
	}
	return &NetToolError{Op: op, Err: err}
}

type noopXFRMOps struct{}

func (noopXFRMOps) AddSA(XFRMSAConfig) error                   { return nil }
func (noopXFRMOps) DelSA(XFRMSAConfig) error                   { return nil }
func (noopXFRMOps) AddSP(XFRMSPConfig) error                   { return nil }
func (noopXFRMOps) DelSP(XFRMSPConfig) error                   { return nil }
func (noopXFRMOps) AddXFRMInterface(string, int, string) error { return nil }
func (noopXFRMOps) DelXFRMInterface(string) error              { return nil }
func (noopXFRMOps) FlushAll() error                            { return nil }

type netlinkXFRMOps struct{}

func (netlinkXFRMOps) AddSA(cfg XFRMSAConfig) error {
	state, err := buildXfrmState(cfg)
	if err != nil {
		return err
	}
	return netlink.XfrmStateAdd(state)
}

func (netlinkXFRMOps) DelSA(cfg XFRMSAConfig) error {
	state, err := buildXfrmState(cfg)
	if err != nil {
		return err
	}
	return netlink.XfrmStateDel(state)
}

func (netlinkXFRMOps) AddSP(cfg XFRMSPConfig) error {
	policy, err := buildXfrmPolicy(cfg)
	if err != nil {
		return err
	}
	return netlink.XfrmPolicyAdd(policy)
}

func (netlinkXFRMOps) DelSP(cfg XFRMSPConfig) error {
	policy, err := buildXfrmPolicy(cfg)
	if err != nil {
		return err
	}
	return netlink.XfrmPolicyDel(policy)
}

func (netlinkXFRMOps) AddXFRMInterface(name string, ifID int, parent string) error {
	link := &netlink.Xfrmi{
		LinkAttrs: netlink.LinkAttrs{Name: name},
		Ifid:      uint32(ifID),
	}
	if parent != "" {
		parentLink, err := netlink.LinkByName(parent)
		if err != nil {
			return err
		}
		link.ParentIndex = parentLink.Attrs().Index
	}
	return netlink.LinkAdd(link)
}

func (netlinkXFRMOps) DelXFRMInterface(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	return netlink.LinkDel(link)
}

func (netlinkXFRMOps) FlushAll() error {
	if err := netlink.XfrmPolicyFlush(); err != nil {
		return err
	}
	return netlink.XfrmStateFlush(0)
}

func buildXfrmState(cfg XFRMSAConfig) (*netlink.XfrmState, error) {
	if err := validateSAConfig(cfg); err != nil {
		return nil, err
	}
	state := &netlink.XfrmState{
		Src:          cloneIP(cfg.Src),
		Dst:          cloneIP(cfg.Dst),
		Proto:        xfrmProto(cfg.Protocol),
		Mode:         xfrmMode(cfg.Mode),
		Spi:          int(cfg.SPI),
		Reqid:        cfg.ReqID,
		Ifid:         cfg.IfID,
		ReplayWindow: cfg.Replay,
	}
	if cfg.Mark != 0 {
		state.Mark = &netlink.XfrmMark{Value: cfg.Mark, Mask: 0xffffffff}
	}
	if cfg.OutputMark != 0 {
		state.OutputMark = &netlink.XfrmMark{Value: cfg.OutputMark, Mask: 0xffffffff}
	}
	if cfg.Aead != nil {
		state.Aead = &netlink.XfrmStateAlgo{Name: cfg.Aead.Name, Key: cloneBytes(cfg.EncKey), ICVLen: cfg.Aead.ICVBits}
	} else {
		state.Crypt = &netlink.XfrmStateAlgo{Name: cfg.Crypt.Name, Key: cloneBytes(cfg.EncKey)}
		state.Auth = &netlink.XfrmStateAlgo{Name: cfg.Auth.Name, Key: cloneBytes(cfg.AuthKey), TruncateLen: cfg.Auth.TruncateBits}
	}
	if cfg.LocalPort != 0 || cfg.RemotePort != 0 {
		state.Encap = &netlink.XfrmStateEncap{
			Type:            netlink.XFRM_ENCAP_ESPINUDP,
			SrcPort:         cfg.LocalPort,
			DstPort:         cfg.RemotePort,
			OriginalAddress: cloneIP(cfg.Src),
		}
	}
	return state, nil
}

func buildXfrmPolicy(cfg XFRMSPConfig) (*netlink.XfrmPolicy, error) {
	if err := validateSPConfig(cfg); err != nil {
		return nil, err
	}
	policy := &netlink.XfrmPolicy{
		Src:      cloneIPNet(cfg.Src),
		Dst:      cloneIPNet(cfg.Dst),
		Proto:    xfrmProto(cfg.Protocol),
		SrcPort:  cfg.LocalPort,
		DstPort:  cfg.RemotePort,
		Dir:      xfrmDir(cfg.Dir),
		Priority: cfg.Priority,
		Action:   netlink.XFRM_POLICY_ALLOW,
		Ifid:     cfg.IfID,
	}
	if cfg.Mark != 0 {
		policy.Mark = &netlink.XfrmMark{Value: cfg.Mark, Mask: 0xffffffff}
	}
	policy.Tmpls = []netlink.XfrmPolicyTmpl{{
		Src:   cloneIP(cfg.TmplSrc),
		Dst:   cloneIP(cfg.TmplDst),
		Proto: xfrmProto(cfg.Protocol),
		Mode:  xfrmMode(cfg.Mode),
		Spi:   int(cfg.TmplSPI),
		Reqid: cfg.ReqID,
	}}
	return policy, nil
}

func xfrmProto(proto string) netlink.Proto {
	switch proto {
	case "", "esp":
		return netlink.XFRM_PROTO_ESP
	case "ah":
		return netlink.XFRM_PROTO_AH
	case "comp":
		return netlink.XFRM_PROTO_COMP
	default:
		return netlink.XFRM_PROTO_ESP
	}
}

func xfrmMode(mode string) netlink.Mode {
	switch mode {
	case "", "transport":
		return netlink.XFRM_MODE_TRANSPORT
	case "tunnel":
		return netlink.XFRM_MODE_TUNNEL
	case "beet":
		return netlink.XFRM_MODE_BEET
	default:
		return netlink.XFRM_MODE_TRANSPORT
	}
}

func xfrmDir(dir string) netlink.Dir {
	switch dir {
	case "in", "inbound":
		return netlink.XFRM_DIR_IN
	case "fwd", "forward":
		return netlink.XFRM_DIR_FWD
	default:
		return netlink.XFRM_DIR_OUT
	}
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

func runCleanup(undos []func() error) error {
	var firstErr error
	for i := len(undos) - 1; i >= 0; i-- {
		if err := undos[i](); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func deleteLinkIfExists(name string) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return
	}
	_ = netlink.LinkDel(link)
}
