package driver

import (
	"errors"
	"net"
	"reflect"
	"testing"

	"github.com/iniwex5/netlink"
)

func TestIKEv2AlgToXFRMAlgorithms(t *testing.T) {
	crypt, err := IKEv2AlgToXFRMCrypt(12, 256)
	if err != nil {
		t.Fatalf("IKEv2AlgToXFRMCrypt AES-CBC: %v", err)
	}
	if crypt.Name != "cbc(aes)" || crypt.KeyBits != 256 {
		t.Fatalf("crypt = %#v", crypt)
	}
	ctr, err := IKEv2AlgToXFRMCrypt(13, 0)
	if err != nil {
		t.Fatalf("IKEv2AlgToXFRMCrypt AES-CTR: %v", err)
	}
	if ctr.Name != "rfc3686(ctr(aes))" || ctr.KeyBits != 128 {
		t.Fatalf("ctr = %#v", ctr)
	}
	auth, err := IKEv2AlgToXFRMAuth(12)
	if err != nil {
		t.Fatalf("IKEv2AlgToXFRMAuth SHA256: %v", err)
	}
	if auth.Name != "hmac(sha256)" || auth.KeyBits != 256 || auth.TruncateBits != 128 {
		t.Fatalf("auth = %#v", auth)
	}
	aead, err := IKEv2AlgToXFRMAead(20, 128)
	if err != nil {
		t.Fatalf("IKEv2AlgToXFRMAead GCM-16: %v", err)
	}
	if aead.Name != "rfc4106(gcm(aes))" || aead.KeyBits != 160 || aead.ICVBits != 128 {
		t.Fatalf("aead = %#v", aead)
	}
	ccm, err := IKEv2AlgToXFRMAead(14, 256)
	if err != nil {
		t.Fatalf("IKEv2AlgToXFRMAead CCM-8: %v", err)
	}
	if ccm.Name != "rfc4309(ccm(aes))" || ccm.KeyBits != 280 || ccm.ICVBits != 64 {
		t.Fatalf("ccm = %#v", ccm)
	}
}

func TestIsAEADAlgorithm(t *testing.T) {
	for _, id := range []uint16{14, 15, 16, 18, 19, 20} {
		if !IsAEADAlgorithm(id) {
			t.Fatalf("IsAEADAlgorithm(%d) = false", id)
		}
	}
	for _, id := range []uint16{1, 2, 12, 13, 17, 21} {
		if IsAEADAlgorithm(id) {
			t.Fatalf("IsAEADAlgorithm(%d) = true", id)
		}
	}
}

func TestXFRMManagerCleanupRollsBackInReverseOrder(t *testing.T) {
	ops := &recordingXFRMOps{}
	m := NewXFRMManager(ops)
	crypt := &XFRMCryptAlgo{Name: "cbc(aes)", KeyBits: 128}
	auth := &XFRMAuthAlgo{Name: "hmac(sha1)", KeyBits: 160, TruncateBits: 96}
	_, ipnet, err := net.ParseCIDR("10.0.0.0/32")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}
	sa := XFRMSAConfig{Src: net.ParseIP("192.0.2.1"), Dst: net.ParseIP("192.0.2.2"), SPI: 0x11223344, Crypt: crypt, Auth: auth}
	sp := XFRMSPConfig{Src: ipnet, Dst: ipnet, Dir: "out"}
	if err := m.AddXFRMInterface("xfrm-vowifi", 7, "eth0"); err != nil {
		t.Fatalf("AddXFRMInterface: %v", err)
	}
	if err := m.AddSA(sa); err != nil {
		t.Fatalf("AddSA: %v", err)
	}
	if err := m.AddSP(sp); err != nil {
		t.Fatalf("AddSP: %v", err)
	}
	if got := len(m.UndoFuncs()); got != 3 {
		t.Fatalf("UndoFuncs len = %d", got)
	}
	if err := m.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	want := []string{
		"add-if:xfrm-vowifi:7:eth0",
		"add-sa:11223344",
		"add-sp:out",
		"del-sp:out",
		"del-sa:11223344",
		"del-if:xfrm-vowifi",
	}
	if !reflect.DeepEqual(ops.calls, want) {
		t.Fatalf("calls = %#v, want %#v", ops.calls, want)
	}
	if got := len(m.UndoFuncs()); got != 0 {
		t.Fatalf("UndoFuncs after Cleanup len = %d", got)
	}
}

func TestXFRMManagerWrapsOperationError(t *testing.T) {
	boom := errors.New("boom")
	m := NewXFRMManager(&recordingXFRMOps{err: boom})
	err := m.AddXFRMInterface("xfrm-vowifi", 7, "")
	var netErr *NetToolError
	if !errors.As(err, &netErr) {
		t.Fatalf("AddXFRMInterface error = %v, want NetToolError", err)
	}
	if !errors.Is(err, boom) || netErr.Op != "xfrm add interface" {
		t.Fatalf("wrapped error = %#v", netErr)
	}
}

func TestBuildXfrmStateCBCAndAEAD(t *testing.T) {
	crypt := &XFRMCryptAlgo{Name: "cbc(aes)", KeyBits: 128}
	auth := &XFRMAuthAlgo{Name: "hmac(sha256)", KeyBits: 256, TruncateBits: 128}
	state, err := buildXfrmState(XFRMSAConfig{
		Src:        net.ParseIP("192.0.2.1"),
		Dst:        net.ParseIP("198.51.100.2"),
		SPI:        0x01020304,
		ReqID:      77,
		IfID:       9,
		Mark:       0x55,
		OutputMark: 0x66,
		Mode:       "transport",
		Protocol:   "esp",
		Crypt:      crypt,
		Auth:       auth,
		EncKey:     []byte{1, 2, 3, 4},
		AuthKey:    []byte{5, 6, 7, 8},
		Replay:     64,
		LocalPort:  4500,
		RemotePort: 4500,
	})
	if err != nil {
		t.Fatalf("buildXfrmState CBC: %v", err)
	}
	if state.Proto != netlink.XFRM_PROTO_ESP || state.Mode != netlink.XFRM_MODE_TRANSPORT || state.Spi != 0x01020304 || state.Reqid != 77 || state.Ifid != 9 {
		t.Fatalf("state core = %#v", state)
	}
	if state.Crypt == nil || state.Crypt.Name != "cbc(aes)" || !reflect.DeepEqual(state.Crypt.Key, []byte{1, 2, 3, 4}) {
		t.Fatalf("state Crypt = %#v", state.Crypt)
	}
	if state.Auth == nil || state.Auth.Name != "hmac(sha256)" || state.Auth.TruncateLen != 128 || !reflect.DeepEqual(state.Auth.Key, []byte{5, 6, 7, 8}) {
		t.Fatalf("state Auth = %#v", state.Auth)
	}
	if state.Mark == nil || state.Mark.Value != 0x55 || state.Mark.Mask != 0xffffffff || state.OutputMark == nil || state.OutputMark.Value != 0x66 {
		t.Fatalf("marks = %#v/%#v", state.Mark, state.OutputMark)
	}
	if state.Encap == nil || state.Encap.Type != netlink.XFRM_ENCAP_ESPINUDP || state.Encap.SrcPort != 4500 || state.Encap.DstPort != 4500 {
		t.Fatalf("encap = %#v", state.Encap)
	}

	aead := &XFRMAeadAlgo{Name: "rfc4106(gcm(aes))", KeyBits: 160, ICVBits: 128}
	state, err = buildXfrmState(XFRMSAConfig{
		Src:    net.ParseIP("192.0.2.1"),
		Dst:    net.ParseIP("198.51.100.2"),
		SPI:    0x11223344,
		Aead:   aead,
		EncKey: []byte{9, 9, 9, 9},
	})
	if err != nil {
		t.Fatalf("buildXfrmState AEAD: %v", err)
	}
	if state.Aead == nil || state.Aead.Name != "rfc4106(gcm(aes))" || state.Aead.ICVLen != 128 || state.Crypt != nil || state.Auth != nil {
		t.Fatalf("AEAD state algs = aead %#v crypt %#v auth %#v", state.Aead, state.Crypt, state.Auth)
	}
}

func TestBuildXfrmPolicy(t *testing.T) {
	_, src, err := net.ParseCIDR("10.0.0.0/24")
	if err != nil {
		t.Fatalf("ParseCIDR src: %v", err)
	}
	_, dst, err := net.ParseCIDR("2001:db8::/64")
	if err != nil {
		t.Fatalf("ParseCIDR dst: %v", err)
	}
	policy, err := buildXfrmPolicy(XFRMSPConfig{
		Src:        src,
		Dst:        dst,
		Dir:        "in",
		Protocol:   "esp",
		ReqID:      33,
		IfID:       44,
		Mark:       0x99,
		Priority:   1000,
		Mode:       "tunnel",
		TmplSrc:    net.ParseIP("192.0.2.1"),
		TmplDst:    net.ParseIP("198.51.100.2"),
		TmplSPI:    0xabcdef01,
		LocalPort:  5060,
		RemotePort: 5060,
	})
	if err != nil {
		t.Fatalf("buildXfrmPolicy: %v", err)
	}
	if policy.Dir != netlink.XFRM_DIR_IN || policy.Proto != netlink.XFRM_PROTO_ESP || policy.Action != netlink.XFRM_POLICY_ALLOW {
		t.Fatalf("policy core = %#v", policy)
	}
	if policy.Priority != 1000 || policy.Ifid != 44 || policy.SrcPort != 5060 || policy.DstPort != 5060 {
		t.Fatalf("policy selectors = %#v", policy)
	}
	if policy.Mark == nil || policy.Mark.Value != 0x99 || policy.Mark.Mask != 0xffffffff {
		t.Fatalf("policy mark = %#v", policy.Mark)
	}
	if len(policy.Tmpls) != 1 || policy.Tmpls[0].Mode != netlink.XFRM_MODE_TUNNEL || policy.Tmpls[0].Spi != 0xabcdef01 || policy.Tmpls[0].Reqid != 33 {
		t.Fatalf("policy templates = %#v", policy.Tmpls)
	}
}

type recordingXFRMOps struct {
	calls []string
	err   error
}

func (o *recordingXFRMOps) AddSA(cfg XFRMSAConfig) error {
	o.calls = append(o.calls, "add-sa:"+hex32(cfg.SPI))
	return o.err
}

func (o *recordingXFRMOps) DelSA(cfg XFRMSAConfig) error {
	o.calls = append(o.calls, "del-sa:"+hex32(cfg.SPI))
	return nil
}

func (o *recordingXFRMOps) AddSP(cfg XFRMSPConfig) error {
	o.calls = append(o.calls, "add-sp:"+cfg.Dir)
	return o.err
}

func (o *recordingXFRMOps) DelSP(cfg XFRMSPConfig) error {
	o.calls = append(o.calls, "del-sp:"+cfg.Dir)
	return nil
}

func (o *recordingXFRMOps) AddXFRMInterface(name string, ifID int, parent string) error {
	o.calls = append(o.calls, "add-if:"+name+":7:"+parent)
	return o.err
}

func (o *recordingXFRMOps) DelXFRMInterface(name string) error {
	o.calls = append(o.calls, "del-if:"+name)
	return nil
}

func (o *recordingXFRMOps) FlushAll() error {
	o.calls = append(o.calls, "flush")
	return o.err
}

func hex32(v uint32) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		out[i] = digits[v&0xf]
		v >>= 4
	}
	return string(out)
}
