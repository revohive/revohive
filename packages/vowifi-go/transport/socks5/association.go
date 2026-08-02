package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

type Stage string

const (
	StageTCPConnect   Stage = "proxy_tcp_connect"
	StageHandshake    Stage = "proxy_handshake"
	StageAuth         Stage = "proxy_auth"
	StageUDPAssociate Stage = "proxy_udp_associate"
	StageDNS          Stage = "proxy_dns"
	StageUDPRelay     Stage = "proxy_udp_relay"
	StageControl      Stage = "proxy_control_closed"
)

type StageError struct {
	Stage Stage
	Err   error
}

func (e *StageError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err == nil {
		return string(e.Stage)
	}
	return fmt.Sprintf("%s: %v", e.Stage, e.Err)
}

func (e *StageError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func ErrorStage(err error) Stage {
	var staged *StageError
	if errors.As(err, &staged) {
		return staged.Stage
	}
	return ""
}

func stageError(stage Stage, err error) error {
	if err == nil {
		return nil
	}
	var staged *StageError
	if errors.As(err, &staged) {
		return err
	}
	return &StageError{Stage: stage, Err: err}
}

type Config struct {
	Addr        string
	Username    string
	Password    string
	DialTimeout time.Duration
}

type Association struct {
	control net.Conn
	udp     *net.UDPConn
	relay   *net.UDPAddr
	auth    byte

	done      chan struct{}
	closeOnce sync.Once
	receiveMu sync.Mutex
	readBuf   []byte
	mu        sync.RWMutex
	terminal  error
}

func DialUDP(ctx context.Context, cfg Config) (*Association, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		return nil, stageError(StageTCPConnect, errors.New("empty SOCKS5 address"))
	}
	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	control, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, stageError(StageTCPConnect, err)
	}
	cleanupControl := true
	defer func() {
		if cleanupControl {
			_ = control.Close()
		}
	}()

	if err := control.SetDeadline(connectionDeadline(ctx, timeout)); err != nil {
		return nil, stageError(StageHandshake, err)
	}
	auth, err := negotiate(control, cfg.Username, cfg.Password)
	if err != nil {
		return nil, err
	}

	udp, err := bindAssociationUDP(control)
	if err != nil {
		return nil, stageError(StageUDPAssociate, err)
	}
	cleanupUDP := true
	defer func() {
		if cleanupUDP {
			_ = udp.Close()
		}
	}()

	bound, ok := udp.LocalAddr().(*net.UDPAddr)
	if !ok || bound == nil {
		return nil, stageError(StageUDPAssociate, errors.New("UDP local address unavailable"))
	}
	relayWire, err := requestUDPAssociate(control, AddressFromUDP(bound))
	if err != nil {
		return nil, err
	}
	relay, err := resolveRelay(ctx, control, relayWire)
	if err != nil {
		return nil, stageError(StageUDPAssociate, err)
	}
	if err := validateRelayFamily(bound.IP, relay.IP); err != nil {
		return nil, stageError(StageUDPAssociate, err)
	}
	if err := control.SetDeadline(time.Time{}); err != nil {
		return nil, stageError(StageHandshake, err)
	}

	a := &Association{
		control: control,
		udp:     udp,
		relay:   relay,
		auth:    auth,
		done:    make(chan struct{}),
		readBuf: make([]byte, 65535),
	}
	cleanupControl = false
	cleanupUDP = false
	go a.monitorControl()
	return a, nil
}

func negotiate(conn io.ReadWriter, username, password string) (byte, error) {
	methods := []byte{authNone}
	if strings.TrimSpace(username) != "" {
		methods = []byte{authUserPassword, authNone}
	}
	req := append([]byte{version5, byte(len(methods))}, methods...)
	if _, err := conn.Write(req); err != nil {
		return 0, stageError(StageHandshake, fmt.Errorf("write method negotiation: %w", err))
	}
	var response [2]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return 0, stageError(StageHandshake, fmt.Errorf("read method negotiation: %w", err))
	}
	if response[0] != version5 {
		return 0, stageError(StageHandshake, fmt.Errorf("unexpected SOCKS version 0x%02x", response[0]))
	}
	switch response[1] {
	case authNone:
		return response[1], nil
	case authUserPassword:
		if strings.TrimSpace(username) == "" {
			return 0, stageError(StageAuth, errors.New("SOCKS5 server requires username/password"))
		}
		if err := authenticateUserPassword(conn, username, password); err != nil {
			return 0, err
		}
		return response[1], nil
	case authNoAcceptable:
		return 0, stageError(StageAuth, errors.New("SOCKS5 server rejected all authentication methods"))
	default:
		return 0, stageError(StageAuth, fmt.Errorf("unsupported authentication method 0x%02x", response[1]))
	}
}

func (a *Association) AuthenticationMethod() string {
	if a == nil {
		return ""
	}
	switch a.auth {
	case authNone:
		return "noauth"
	case authUserPassword:
		return "username_password"
	default:
		return fmt.Sprintf("0x%02x", a.auth)
	}
}

func authenticateUserPassword(conn io.ReadWriter, username, password string) error {
	if len(username) == 0 || len(username) > 255 || len(password) > 255 {
		return stageError(StageAuth, errors.New("invalid username/password length"))
	}
	req := make([]byte, 0, 3+len(username)+len(password))
	req = append(req, userPassVersion, byte(len(username)))
	req = append(req, username...)
	req = append(req, byte(len(password)))
	req = append(req, password...)
	if _, err := conn.Write(req); err != nil {
		return stageError(StageAuth, fmt.Errorf("write username/password authentication: %w", err))
	}
	var response [2]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return stageError(StageAuth, fmt.Errorf("read username/password authentication: %w", err))
	}
	if response[0] != userPassVersion || response[1] != 0 {
		return stageError(StageAuth, fmt.Errorf("username/password authentication failed: version=0x%02x status=0x%02x", response[0], response[1]))
	}
	return nil
}

func bindAssociationUDP(control net.Conn) (*net.UDPConn, error) {
	tcpLocal, ok := control.LocalAddr().(*net.TCPAddr)
	if !ok || tcpLocal == nil || tcpLocal.IP == nil {
		return nil, errors.New("SOCKS5 TCP local address unavailable")
	}
	network := "udp4"
	if tcpLocal.IP.To4() == nil {
		network = "udp6"
	}
	return net.ListenUDP(network, &net.UDPAddr{IP: append(net.IP(nil), tcpLocal.IP...), Port: 0, Zone: tcpLocal.Zone})
}

func requestUDPAssociate(control net.Conn, client Address) (Address, error) {
	req := []byte{version5, commandUDPAssociate, 0}
	var err error
	req, err = appendAddress(req, client)
	if err != nil {
		return Address{}, stageError(StageUDPAssociate, err)
	}
	if _, err := control.Write(req); err != nil {
		return Address{}, stageError(StageUDPAssociate, fmt.Errorf("write UDP ASSOCIATE: %w", err))
	}
	var header [4]byte
	if _, err := io.ReadFull(control, header[:]); err != nil {
		return Address{}, stageError(StageUDPAssociate, fmt.Errorf("read UDP ASSOCIATE response: %w", err))
	}
	if header[0] != version5 || header[2] != 0 {
		return Address{}, stageError(StageUDPAssociate, fmt.Errorf("invalid UDP ASSOCIATE response header: %x", header))
	}
	if header[1] != replySuccess {
		return Address{}, stageError(StageUDPAssociate, fmt.Errorf("UDP ASSOCIATE rejected: status=0x%02x", header[1]))
	}
	relay, err := readAddress(control, header[3])
	if err != nil {
		return Address{}, stageError(StageUDPAssociate, err)
	}
	if relay.Port <= 0 {
		return Address{}, stageError(StageUDPAssociate, errors.New("SOCKS5 relay returned zero port"))
	}
	return relay, nil
}

func resolveRelay(ctx context.Context, control net.Conn, wire Address) (*net.UDPAddr, error) {
	host := strings.Trim(strings.TrimSpace(wire.Host), "[]")
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		remote, ok := control.RemoteAddr().(*net.TCPAddr)
		if !ok || remote == nil || remote.IP == nil {
			return nil, errors.New("cannot replace wildcard relay address")
		}
		return &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: wire.Port, Zone: remote.Zone}, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: wire.Port}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve SOCKS5 relay %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("resolve SOCKS5 relay %q: no addresses", host)
	}
	remote, _ := control.RemoteAddr().(*net.TCPAddr)
	for _, candidate := range addrs {
		if remote == nil || remote.IP == nil || (remote.IP.To4() == nil) == (candidate.IP.To4() == nil) {
			return &net.UDPAddr{IP: candidate.IP, Port: wire.Port, Zone: candidate.Zone}, nil
		}
	}
	return &net.UDPAddr{IP: addrs[0].IP, Port: wire.Port, Zone: addrs[0].Zone}, nil
}

func validateRelayFamily(localIP, relayIP net.IP) error {
	if localIP == nil || relayIP == nil {
		return errors.New("UDP association address family unavailable")
	}
	if (localIP.To4() == nil) != (relayIP.To4() == nil) {
		return fmt.Errorf("SOCKS5 relay address family differs from UDP client: local=%s relay=%s", localIP, relayIP)
	}
	return nil
}

func connectionDeadline(ctx context.Context, timeout time.Duration) time.Time {
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		return ctxDeadline
	}
	return deadline
}

func (a *Association) RelayAddr() *net.UDPAddr {
	if a == nil || a.relay == nil {
		return nil
	}
	out := *a.relay
	out.IP = append(net.IP(nil), a.relay.IP...)
	return &out
}

func (a *Association) LocalAddr() *net.UDPAddr {
	if a == nil || a.udp == nil {
		return nil
	}
	addr, _ := a.udp.LocalAddr().(*net.UDPAddr)
	if addr == nil {
		return nil
	}
	out := *addr
	out.IP = append(net.IP(nil), addr.IP...)
	return &out
}

func (a *Association) Done() <-chan struct{} {
	if a == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return a.done
}

func (a *Association) Err() error {
	if a == nil {
		return net.ErrClosed
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.terminal
}

func (a *Association) SendTo(destination Address, payload []byte) error {
	if a == nil || a.udp == nil || a.relay == nil {
		return stageError(StageUDPRelay, net.ErrClosed)
	}
	select {
	case <-a.done:
		return stageError(StageUDPRelay, firstError(a.Err(), net.ErrClosed))
	default:
	}
	datagram, err := EncodeUDPDatagram(destination, payload)
	if err != nil {
		return stageError(StageUDPRelay, err)
	}
	if _, err := a.udp.WriteToUDP(datagram, a.relay); err != nil {
		return stageError(StageUDPRelay, err)
	}
	return nil
}

func (a *Association) ReceiveFrom(ctx context.Context) (Address, []byte, error) {
	if a == nil || a.udp == nil {
		return Address{}, nil, stageError(StageUDPRelay, net.ErrClosed)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	a.receiveMu.Lock()
	defer a.receiveMu.Unlock()
	deadline := time.Time{}
	if d, ok := ctx.Deadline(); ok {
		deadline = d
	}
	if err := a.udp.SetReadDeadline(deadline); err != nil {
		return Address{}, nil, stageError(StageUDPRelay, err)
	}
	for {
		n, source, err := a.udp.ReadFromUDP(a.readBuf)
		if err != nil {
			if ctx.Err() != nil {
				return Address{}, nil, ctx.Err()
			}
			if terminal := a.Err(); terminal != nil {
				return Address{}, nil, terminal
			}
			return Address{}, nil, stageError(StageUDPRelay, err)
		}
		if !udpAddrEqual(source, a.relay) {
			continue
		}
		remote, payload, err := DecodeUDPDatagram(a.readBuf[:n])
		if err != nil {
			return Address{}, nil, stageError(StageUDPRelay, err)
		}
		return remote, payload, nil
	}
}

func (a *Association) Close() error {
	if a == nil {
		return nil
	}
	a.shutdown(nil)
	return nil
}

func (a *Association) monitorControl() {
	var one [1]byte
	_, err := a.control.Read(one[:])
	if err == nil {
		err = errors.New("unexpected data on SOCKS5 UDP control connection")
	} else if errors.Is(err, net.ErrClosed) {
		return
	} else {
		err = fmt.Errorf("SOCKS5 UDP control connection closed: %w", err)
	}
	a.shutdown(stageError(StageControl, err))
}

func (a *Association) shutdown(err error) {
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.terminal = err
		a.mu.Unlock()
		close(a.done)
		if a.control != nil {
			_ = a.control.Close()
		}
		if a.udp != nil {
			_ = a.udp.Close()
		}
	})
}

func udpAddrEqual(left, right *net.UDPAddr) bool {
	return left != nil && right != nil && left.Port == right.Port && left.IP.Equal(right.IP) && left.Zone == right.Zone
}

func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
