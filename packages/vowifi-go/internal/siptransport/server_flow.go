package siptransport

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/emiago/sipgo/sip"
	"go.uber.org/zap"
)

func (t *SIPNetworkTransport) observeServerFlow(conn net.Conn) net.Conn {
	if t == nil || conn == nil {
		return conn
	}
	now := time.Now()
	remote := ""
	local := ""
	if addr := conn.RemoteAddr(); addr != nil {
		remote = addr.String()
	}
	if addr := conn.LocalAddr(); addr != nil {
		local = addr.String()
	}
	t.mu.Lock()
	t.serverFlowID++
	flowID := t.serverFlowID
	t.serverFlowActive = true
	t.serverFlowAccepted = now
	t.serverFlowLastRead = time.Time{}
	t.serverFlowLastMsg = time.Time{}
	t.serverFlowRemote = remote
	flow := newServerFlowConn(
		conn,
		func(n int) { t.recordServerFlowRead(flowID, n) },
		func(err error) { t.recordServerFlowEnd(flowID, err) },
		func() { t.releaseServerFlow(flowID) },
	)
	if t.serverFlows == nil {
		t.serverFlows = make(map[uint64]*serverFlowConn)
	}
	t.serverFlows[flowID] = flow
	t.mu.Unlock()
	t.logger.Info("IMS server TCP flow 已建立",
		zap.Uint64("flow_id", flowID),
		zap.String("local", local),
		zap.String("remote", remote),
		zap.Duration("tcp_keepalive_period", sipTCPKeepalivePeriod),
	)
	return flow
}

func (t *SIPNetworkTransport) releaseServerFlow(flowID uint64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	delete(t.serverFlows, flowID)
	t.mu.Unlock()
}

func (t *SIPNetworkTransport) closeServerFlows() error {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	flows := make([]*serverFlowConn, 0, len(t.serverFlows))
	for _, flow := range t.serverFlows {
		flows = append(flows, flow)
	}
	t.mu.RUnlock()
	var closeErr error
	for _, flow := range flows {
		closeErr = errors.Join(closeErr, flow.Shutdown())
	}
	deadline := time.NewTimer(sipServeReadyTimeout)
	defer deadline.Stop()
	for _, flow := range flows {
		select {
		case <-flow.Closed():
		case <-deadline.C:
			return errors.Join(closeErr, errors.New("IMS SIP server connection owner did not release flow"))
		}
	}
	return closeErr
}

func (t *SIPNetworkTransport) recordServerFlowRead(flowID uint64, bytes int) {
	if t == nil || bytes <= 0 {
		return
	}
	now := time.Now()
	t.mu.Lock()
	if flowID != t.serverFlowID {
		t.mu.Unlock()
		return
	}
	t.serverFlowLastRead = now
	remote := t.serverFlowRemote
	t.mu.Unlock()
	t.logger.Debug("IMS server TCP flow 收到数据",
		zap.Uint64("flow_id", flowID),
		zap.String("remote", remote),
		zap.Int("bytes", bytes),
		zap.Time("last_read", now),
	)
}

func (t *SIPNetworkTransport) recordServerFlowMESSAGE(req *sip.Request) {
	if t == nil {
		return
	}
	now := time.Now()
	t.mu.Lock()
	t.serverFlowLastMsg = now
	flowID := t.serverFlowID
	remote := t.serverFlowRemote
	t.mu.Unlock()
	callID := ""
	if req != nil {
		if header := req.GetHeader("Call-ID"); header != nil {
			callID = strings.TrimSpace(header.Value())
		}
	}
	t.logger.Info("IMS server TCP flow 收到 MT MESSAGE",
		zap.Uint64("flow_id", flowID),
		zap.String("remote", remote),
		zap.String("call_id", callID),
		zap.Time("last_message", now),
	)
}

func (t *SIPNetworkTransport) recordServerFlowEnd(flowID uint64, flowErr error) {
	if t == nil {
		return
	}
	now := time.Now()
	t.mu.Lock()
	if flowID != t.serverFlowID {
		t.mu.Unlock()
		return
	}
	t.serverFlowActive = false
	acceptedAt := t.serverFlowAccepted
	lastRead := t.serverFlowLastRead
	lastMessage := t.serverFlowLastMsg
	remote := t.serverFlowRemote
	closed := t.closed
	t.mu.Unlock()
	fields := []zap.Field{
		zap.Uint64("flow_id", flowID),
		zap.String("remote", remote),
		zap.Time("closed_at", now),
		zap.Time("accepted_at", acceptedAt),
		zap.Time("last_read", lastRead),
		zap.Time("last_message", lastMessage),
	}
	if flowErr != nil {
		fields = append(fields, zap.Error(flowErr))
	}
	if closed {
		t.logger.Info("IMS server TCP flow 已关闭", fields...)
		return
	}
	t.logger.Info("IMS server TCP flow 已结束，listener 继续等待按需连接", fields...)
}

func (t *SIPNetworkTransport) handleInboundRequest(req *sip.Request, tx sip.ServerTransaction) {
	ctx := context.Background()
	if tx != nil {
		ctx = sip.ServerTransactionContext(tx)
	}
	t.mu.RLock()
	handler := t.inboundHandlers[req.Method]
	t.mu.RUnlock()
	if req.Method == sip.MESSAGE {
		t.recordServerFlowMESSAGE(req)
	}
	var res *sip.Response
	var err error
	if handler == nil {
		res = sip.NewResponseFromRequest(req, sip.StatusServiceUnavailable, "Service Unavailable", nil)
	} else {
		res, err = handler(ctx, req)
	}
	if res == nil {
		if err != nil {
			res = sip.NewResponseFromRequest(req, sip.StatusInternalServerError, "Internal Server Error", nil)
		} else {
			res = sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
		}
	}
	if tx != nil {
		_ = tx.Respond(res)
		return
	}
	_ = t.server.WriteResponse(res)
}

type serverFlowConn struct {
	net.Conn
	onRead    func(int)
	onEnd     func(error)
	onClosed  func()
	endOnce   sync.Once
	closeOnce sync.Once
	closed    chan struct{}
	closeErr  error
}

func newServerFlowConn(conn net.Conn, onRead func(int), onEnd func(error), onClosed func()) *serverFlowConn {
	return &serverFlowConn{
		Conn: conn, onRead: onRead, onEnd: onEnd, onClosed: onClosed, closed: make(chan struct{}),
	}
}

func (c *serverFlowConn) Read(buf []byte) (int, error) {
	n, err := c.Conn.Read(buf)
	if n > 0 && c.onRead != nil {
		c.onRead(n)
	}
	if err != nil {
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			c.finish(err)
		}
	}
	return n, err
}

func (c *serverFlowConn) Close() error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		c.closeErr = c.Conn.Close()
		c.finish(c.closeErr)
		close(c.closed)
		if c.onClosed != nil {
			c.onClosed()
		}
	})
	return c.closeErr
}

func (c *serverFlowConn) Shutdown() error {
	if c == nil || c.Conn == nil {
		return nil
	}
	err := c.Conn.Close()
	c.finish(err)
	return err
}

func (c *serverFlowConn) Closed() <-chan struct{} {
	if c == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return c.closed
}

func (c *serverFlowConn) finish(err error) {
	if c == nil {
		return
	}
	c.endOnce.Do(func() {
		if c.onEnd != nil {
			c.onEnd(err)
		}
	})
}
