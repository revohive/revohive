package swu

import (
	"context"
	"errors"
	"strings"

	"github.com/iniwex5/vowifi-go/internal/ikev2"
	swutransport "github.com/iniwex5/vowifi-go/internal/swu/transport"
)

func (s *Session) ConnectUDP(ctx context.Context) error {
	if s == nil {
		return ErrNotImplemented
	}
	if ctx == nil {
		ctx = context.Background()
	}
	localAddr := strings.TrimSpace(s.cfg.LocalAddr)
	if localAddr == "" {
		localAddr = "0.0.0.0:0"
	}
	remoteAddr := strings.TrimSpace(s.cfg.RemoteAddr)
	if remoteAddr == "" {
		return errors.New("SWu remote address unavailable")
	}
	socket, err := swutransport.NewOuterTransport(s.cfg.Transport, localAddr, remoteAddr)
	if err != nil {
		return err
	}
	if err := socket.Start(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	if s.socket != nil {
		_ = s.socket.Stop()
	}
	s.socket = socket
	s.mu.Unlock()
	if err := s.startSessionRuntime(socket); err != nil {
		s.abortConnect(socket)
		return err
	}
	if err := s.connectOnce(ctx, nil); err != nil {
		s.abortConnect(socket)
		return err
	}
	return nil
}

// abortConnect unwinds a failed ConnectUDP: stop the IKE runtime (dispatcher +
// TaskManager), tear down any partial data plane, drop the socket ownership and
// close it. Matches the binary's connectOnce error paths.
func (s *Session) abortConnect(socket swutransport.OuterTransport) {
	s.stopSessionRuntime()
	s.stopDataPlane()
	s.mu.Lock()
	if s.socket == socket {
		s.socket = nil
	}
	s.mu.Unlock()
	if socket != nil {
		_ = socket.Stop()
	}
}

// bringUpEstablished starts the post-handshake userspace data plane and
// the five established-phase timers (NAT keepalive, DPD, Child-SA rekey, IKE-SA
// rekey, reauth). It is shared by the initial ConnectUDP bring-up and the reauth
// path so both converge on identical lifecycle wiring (binary connectOnce
// 0x1322660 success-tail). It returns the first error without unwinding; callers
// stop the data plane / socket as appropriate to their context.
func (s *Session) bringUpEstablished(ctx context.Context) error {
	s.mu.RLock()
	proxyMode := s.cfg != nil && s.cfg.Transport.Mode == swutransport.TransportModeSOCKS5
	natDetected := s.natDetected
	s.mu.RUnlock()
	if proxyMode && !natDetected {
		return errors.New("SOCKS5 transport requires IKE NAT traversal, but the ePDG did not negotiate NAT-T")
	}
	if err := s.startDataPlane(ctx); err != nil {
		return err
	}
	// The IKE SA is now established: arm the dispatcher's unsolicited handler so
	// server-initiated DPD/Delete/rekey get answered (binary startIKEControlLoop
	// 0x130d360 sets ikeControlAlive in the connectOnce success tail).
	s.ikeMu.Lock()
	s.ikeControlAlive = true
	s.ikeMu.Unlock()
	if err := s.StartNATKeepalive(ctx); err != nil {
		return err
	}
	if err := s.StartDPD(ctx); err != nil {
		return err
	}
	if err := s.StartChildSARekey(ctx); err != nil {
		return err
	}
	if err := s.StartIKESARekey(ctx); err != nil {
		return err
	}
	if err := s.StartIKEReauth(ctx); err != nil {
		return err
	}
	s.logSARekeyTimerParams()
	return nil
}

// stopEstablishedTimers cancels the NAT-keepalive, DPD, and rekey timer
// goroutines without touching the data plane, socket, or the reauth loop's own
// context. The reauth path runs *inside* runIKEReauthLoop, so cancelling
// reauthCancel here would cancel the very ctx passed to the re-handshake's
// Connect call. DPD, Child/IKE rekey, and reauth share ikeMaintenanceMu, while
// these cancellations prevent a queued timer from starting after keys are
// reset. Close cancels all five timers inline itself.
func (s *Session) stopEstablishedTimers() {
	// Disarm the unsolicited handler so a key-wiping reauth reset does not race
	// with the dispatcher trying to decrypt on the old SA.
	s.ikeMu.Lock()
	s.ikeControlAlive = false
	s.ikeMu.Unlock()
	s.mu.Lock()
	cancels := []context.CancelFunc{s.natCancel, s.dpdCancel, s.childRekeyCancel, s.ikeRekeyCancel}
	s.natCancel = nil
	s.dpdCancel = nil
	s.childRekeyCancel = nil
	s.ikeRekeyCancel = nil
	s.mu.Unlock()
	for _, c := range cancels {
		if c != nil {
			c()
		}
	}
}

func (s *Session) Socket() swutransport.OuterTransport {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.socket
}

func (s *Session) Established() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.established
}

func (s *Session) CPConfig() ikev2.CPConfig {
	if s == nil {
		return ikev2.CPConfig{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneCPConfig(s.cpConfig)
}

func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	socket := s.socket
	s.socket = nil
	natCancel := s.natCancel
	s.natCancel = nil
	dpdCancel := s.dpdCancel
	s.dpdCancel = nil
	childRekeyCancel := s.childRekeyCancel
	s.childRekeyCancel = nil
	ikeRekeyCancel := s.ikeRekeyCancel
	s.ikeRekeyCancel = nil
	reauthCancel := s.reauthCancel
	s.reauthCancel = nil
	s.mu.Unlock()
	if natCancel != nil {
		natCancel()
	}
	if dpdCancel != nil {
		dpdCancel()
	}
	if childRekeyCancel != nil {
		childRekeyCancel()
	}
	if ikeRekeyCancel != nil {
		ikeRekeyCancel()
	}
	if reauthCancel != nil {
		reauthCancel()
	}
	s.ikeMu.Lock()
	s.ikeControlAlive = false
	s.ikeMu.Unlock()
	s.stopDataPlane()
	s.stopSessionRuntime()
	if socket != nil {
		return socket.Stop()
	}
	return nil
}
