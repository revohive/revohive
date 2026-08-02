package swu

import (
	"context"
	"sync"
	"time"
)

// This file replicates the binary's windowed IKE request/retransmission engine
// (vohive_v1.5.5: NewTaskManager 0x135dfa0, EnqueueRequest 0x135e280,
// windowLoop 0x135ea60, checkTimeouts 0x135ed80, HandleResponse 0x135e6c0).
// It serializes outgoing IKE requests through a single mutex, caps in-flight
// requests at windowSize, and retransmits on a 500 ms ticker with exponential
// backoff. Replies are routed back to the waiting sender by IKE message ID.

// retransmitTick is the interval at which the window loop checks for timed-out
// requests. The binary hard-codes 500 ms (time.NewTicker(500000000)).
const retransmitTick = 500 * time.Millisecond

// RetryConfig governs IKE request retransmission. Zero values fall back to the
// product defaults via DefaultRetryConfig.
type RetryConfig struct {
	MaxRetries     int
	InitialTimeout time.Duration
	MaxTimeout     time.Duration
	BackoffFactor  float64
}

// DefaultRetryConfig keeps six total send attempts while bounding one silent
// IKE exchange to about 18 seconds. This matches the effective timeout observed
// from the reference runtime and avoids holding startup or liveness recovery for
// the 165 seconds produced by an uncapped 4-second exponential schedule.
func DefaultRetryConfig() RetryConfig {
	return RetryConfig{
		MaxRetries:     5,
		InitialTimeout: time.Second,
		MaxTimeout:     4 * time.Second,
		BackoffFactor:  1.8,
	}
}

func (c RetryConfig) normalized() RetryConfig {
	if c.MaxRetries <= 0 || c.InitialTimeout <= 0 || c.BackoffFactor <= 0 {
		return DefaultRetryConfig()
	}
	return c
}

// retryExhaustionBudget is the nominal time from the initial send until the
// final response deadline. The polling tick can add at most a small scheduling
// delay, but this value makes a long silent IKE wait explicit in diagnostics.
func retryExhaustionBudget(config RetryConfig) time.Duration {
	cfg := config.normalized()
	timeout := cfg.InitialTimeout
	total := timeout
	for retry := 0; retry < cfg.MaxRetries; retry++ {
		timeout = time.Duration(float64(timeout) * cfg.BackoffFactor)
		if cfg.MaxTimeout > 0 && timeout > cfg.MaxTimeout {
			timeout = cfg.MaxTimeout
		}
		total += timeout
	}
	return total
}

// OutgoingMessage is a pending IKE request awaiting its response.
type OutgoingMessage struct {
	MsgID       uint32
	Packets     [][]byte // one or more datagrams (a fragmented send produces several)
	NextTimeout time.Duration
	RetryCount  int
	MaxRetries  int
	Deadline    time.Time
	// Completion is buffered(1): it receives the matching reply, or is closed
	// (delivering a zero-value [][]byte) when retries are exhausted.
	Completion chan [][]byte
	closed     bool
}

// TaskManager owns the IKE retransmission state machine. It is safe for
// concurrent use: EnqueueRequest and HandleResponse may be called from any
// goroutine; all shared state is guarded by mu.
type TaskManager struct {
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	pending    map[uint32]*OutgoingMessage
	queue      []*OutgoingMessage
	windowSize int
	wakeup     chan struct{}
	sendFunc   func([]byte) error
	config     RetryConfig
	tick       time.Duration
}

// NewTaskManager creates a manager over ctx and starts its retransmission loop.
// windowSize <= 0 defaults to 5 (the value connectOnce passes in the binary).
// A zero-value cfg uses the product defaults.
func NewTaskManager(ctx context.Context, cfg RetryConfig, windowSize int, sendFunc func([]byte) error) *TaskManager {
	return newTaskManager(ctx, cfg, windowSize, sendFunc, retransmitTick)
}

func newTaskManager(ctx context.Context, cfg RetryConfig, windowSize int, sendFunc func([]byte) error, tick time.Duration) *TaskManager {
	if windowSize <= 0 {
		windowSize = 5
	}
	if tick <= 0 {
		tick = retransmitTick
	}
	cctx, cancel := context.WithCancel(ctx)
	tm := &TaskManager{
		ctx:        cctx,
		cancel:     cancel,
		pending:    make(map[uint32]*OutgoingMessage),
		windowSize: windowSize,
		wakeup:     make(chan struct{}, 1),
		sendFunc:   sendFunc,
		config:     cfg.normalized(),
		tick:       tick,
	}
	go tm.windowLoop()
	return tm
}

// EnqueueRequest registers a pending request and returns its completion channel.
// If the window has a free slot the first datagram is sent immediately;
// otherwise the request queues until a slot opens. Mirrors EnqueueRequest
// (0x135e280): activate-if-window / else-append-to-queue.
func (tm *TaskManager) EnqueueRequest(msgID uint32, packets [][]byte) chan [][]byte {
	msg := &OutgoingMessage{
		MsgID:       msgID,
		Packets:     packets,
		NextTimeout: tm.config.InitialTimeout,
		MaxRetries:  tm.config.MaxRetries,
		Completion:  make(chan [][]byte, 1),
	}
	tm.mu.Lock()
	if len(tm.pending) < tm.windowSize {
		tm.activateLocked(msg)
	} else {
		tm.queue = append(tm.queue, msg)
	}
	tm.mu.Unlock()
	return msg.Completion
}

// activateLocked records a message as in-flight, sets its deadline, and performs
// the initial send. Caller must hold mu. It pokes the window loop (as the
// binary's activateMessage 0x135e5c0 does via a non-blocking wakeupCh send) so a
// just-activated request is folded into the timeout accounting promptly.
func (tm *TaskManager) activateLocked(msg *OutgoingMessage) {
	msg.Deadline = time.Now().Add(msg.NextTimeout)
	tm.pending[msg.MsgID] = msg
	tm.sendLocked(msg)
	tm.wake()
}

// sendLocked dispatches a message's datagrams via sendFunc. Caller must hold mu,
// matching the binary's single-writer model (sends happen under the TaskManager
// lock, both on initial activate and on retransmit).
func (tm *TaskManager) sendLocked(msg *OutgoingMessage) {
	if tm.sendFunc == nil {
		return
	}
	for _, p := range msg.Packets {
		_ = tm.sendFunc(p)
	}
}

// HandleResponse delivers a reply to the pending request with matching msgID.
// Returns false when no pending request matches, so the caller (the dispatcher)
// can treat the packet as unsolicited and route it elsewhere.
//
// The reply is sent on Completion *after* releasing the lock; because the
// message is removed from pending under the lock, a concurrent checkTimeouts
// cannot close this channel out from under the send.
func (tm *TaskManager) HandleResponse(msgID uint32, reply [][]byte) bool {
	tm.mu.Lock()
	msg, ok := tm.pending[msgID]
	if !ok {
		tm.mu.Unlock()
		return false
	}
	delete(tm.pending, msgID)
	tm.pumpLocked()
	tm.mu.Unlock()
	msg.Completion <- reply
	return true
}

// Forget drops a pending request without delivering a reply. It is used when a
// caller's context is cancelled while waiting: the retransmission must stop so
// the request does not keep consuming the wire after the caller has given up.
// The completion channel is left open (the caller already returned), so a late
// matching response is simply discarded. Idempotent / miss-tolerant.
func (tm *TaskManager) Forget(msgID uint32) {
	if tm == nil {
		return
	}
	tm.mu.Lock()
	if _, ok := tm.pending[msgID]; ok {
		delete(tm.pending, msgID)
		tm.pumpLocked()
	} else {
		// Not in flight — maybe still queued. Remove it from the queue.
		for i, msg := range tm.queue {
			if msg.MsgID == msgID {
				tm.queue = append(tm.queue[:i], tm.queue[i+1:]...)
				break
			}
		}
	}
	tm.mu.Unlock()
}

// pumpLocked activates queued messages until the window is full. Caller holds mu.
func (tm *TaskManager) pumpLocked() {
	for len(tm.pending) < tm.windowSize && len(tm.queue) > 0 {
		msg := tm.queue[0]
		tm.queue = tm.queue[1:]
		tm.activateLocked(msg)
	}
}

func (tm *TaskManager) windowLoop() {
	ticker := time.NewTicker(tm.tick)
	defer ticker.Stop()
	for {
		select {
		case <-tm.ctx.Done():
			tm.shutdown()
			return
		case <-tm.wakeup:
			tm.checkTimeouts()
		case <-ticker.C:
			tm.checkTimeouts()
		}
	}
}

// checkTimeouts retransmits requests whose deadline has elapsed and gives up on
// those that have exhausted MaxRetries (closing their completion channel).
func (tm *TaskManager) checkTimeouts() {
	now := time.Now()
	tm.mu.Lock()
	var exhausted []uint32
	for msgID, msg := range tm.pending {
		if now.Before(msg.Deadline) {
			continue
		}
		if msg.RetryCount >= msg.MaxRetries {
			exhausted = append(exhausted, msgID)
			continue
		}
		msg.RetryCount++
		msg.NextTimeout = time.Duration(float64(msg.NextTimeout) * tm.config.BackoffFactor)
		if tm.config.MaxTimeout > 0 && msg.NextTimeout > tm.config.MaxTimeout {
			msg.NextTimeout = tm.config.MaxTimeout
		}
		msg.Deadline = now.Add(msg.NextTimeout)
		tm.sendLocked(msg)
	}
	for _, msgID := range exhausted {
		msg := tm.pending[msgID]
		delete(tm.pending, msgID)
		if msg != nil && !msg.closed {
			close(msg.Completion)
			msg.closed = true
		}
	}
	if len(exhausted) > 0 {
		tm.pumpLocked()
	}
	tm.mu.Unlock()
}

// shutdown closes every still-pending and queued completion channel so waiting
// senders unblock promptly when the TaskManager is stopped.
func (tm *TaskManager) shutdown() {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	for _, msg := range tm.pending {
		if !msg.closed {
			close(msg.Completion)
			msg.closed = true
		}
	}
	tm.pending = make(map[uint32]*OutgoingMessage)
	for _, msg := range tm.queue {
		if !msg.closed {
			close(msg.Completion)
			msg.closed = true
		}
	}
	tm.queue = nil
}

// Stop cancels the retransmission loop and releases waiters. It is idempotent.
func (tm *TaskManager) Stop() {
	if tm != nil && tm.cancel != nil {
		tm.cancel()
	}
}

// wake pokes the window loop to re-check timeouts immediately.
func (tm *TaskManager) wake() {
	select {
	case tm.wakeup <- struct{}{}:
	default:
	}
}
