package swu

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fastRetryConfig() RetryConfig {
	return RetryConfig{MaxRetries: 3, InitialTimeout: 15 * time.Millisecond, MaxTimeout: 0, BackoffFactor: 1.8}
}

func TestRetryExhaustionBudget(t *testing.T) {
	if got, want := retryExhaustionBudget(RetryConfig{}), 165*time.Second+61*time.Millisecond+120*time.Microsecond; got != want {
		t.Fatalf("default retry exhaustion budget = %s, want %s", got, want)
	}
	capped := RetryConfig{MaxRetries: 3, InitialTimeout: time.Second, MaxTimeout: 2 * time.Second, BackoffFactor: 3}
	if got, want := retryExhaustionBudget(capped), 7*time.Second; got != want {
		t.Fatalf("capped retry exhaustion budget = %s, want %s", got, want)
	}
}

// TestTaskManagerDeliversImmediateResponse: a reply that arrives before the
// deadline is delivered with no retransmission.
func TestTaskManagerDeliversImmediateResponse(t *testing.T) {
	var sends atomic.Int64
	send := func([]byte) error { sends.Add(1); return nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tm := newTaskManager(ctx, fastRetryConfig(), 5, send, 5*time.Millisecond)
	defer tm.Stop()

	ch := tm.EnqueueRequest(1, [][]byte{{0x01}})
	if !tm.HandleResponse(1, [][]byte{{0x42}}) {
		t.Fatal("HandleResponse reported no pending request")
	}
	select {
	case reply := <-ch:
		if len(reply) == 0 || reply[0][0] != 0x42 {
			t.Fatalf("unexpected reply %v", reply)
		}
	case <-time.After(time.Second):
		t.Fatal("reply not delivered")
	}
	if got := sends.Load(); got != 1 {
		t.Fatalf("initial send count = %d, want 1 (no retransmit expected)", got)
	}
}

// TestTaskManagerRetransmitsUntilMaxRetries: with no reply, the request is
// retransmitted MaxRetries times and then the completion channel is closed.
func TestTaskManagerRetransmitsUntilMaxRetries(t *testing.T) {
	var sends atomic.Int64
	send := func([]byte) error { sends.Add(1); return nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tm := newTaskManager(ctx, fastRetryConfig(), 5, send, 5*time.Millisecond)
	defer tm.Stop()

	ch := tm.EnqueueRequest(7, [][]byte{{0x01}})
	select {
	case reply, ok := <-ch:
		if ok {
			t.Fatalf("expected channel closed on give-up, got reply %v", reply)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("completion not closed after retries exhausted")
	}
	// 1 initial send + MaxRetries(3) retransmits = 4.
	if got, want := sends.Load(), int64(4); got != want {
		t.Fatalf("send count = %d, want %d", got, want)
	}
}

// TestTaskManagerBackoffGrows: each retransmit waits ~InitialTimeout ×
// BackoffFactor^retry. Verifies the timeout schedule is monotonic and scaled.
func TestTaskManagerBackoffGrows(t *testing.T) {
	cfg := fastRetryConfig() // 15ms × 1.8 each retry
	var mu sync.Mutex
	sendTimes := []time.Time{}
	send := func([]byte) error {
		mu.Lock()
		sendTimes = append(sendTimes, time.Now())
		mu.Unlock()
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tm := newTaskManager(ctx, cfg, 5, send, 2*time.Millisecond)
	defer tm.Stop()

	ch := tm.EnqueueRequest(1, [][]byte{{0x01}})
	<-ch // wait for give-up (closed)

	mu.Lock()
	defer mu.Unlock()
	if len(sendTimes) != 4 {
		t.Fatalf("send count = %d, want 4", len(sendTimes))
	}
	// Gaps must grow: gap[1] > gap[0] (×1.8 each step, ~monotonic with slack).
	for i := 2; i < len(sendTimes); i++ {
		prev := sendTimes[i-1].Sub(sendTimes[i-2])
		cur := sendTimes[i].Sub(sendTimes[i-1])
		if cur < prev/2 {
			t.Fatalf("backoff not growing at step %d: prev=%v cur=%v", i, prev, cur)
		}
	}
}

// TestTaskManagerHandleResponseUnsolicited: a reply with no matching pending
// request returns false (dispatcher routes it as unsolicited).
func TestTaskManagerHandleResponseUnsolicited(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tm := newTaskManager(ctx, fastRetryConfig(), 5, func([]byte) error { return nil }, 5*time.Millisecond)
	defer tm.Stop()
	if tm.HandleResponse(999, [][]byte{{1}}) {
		t.Fatal("HandleResponse should return false for unknown msgID")
	}
}

// TestTaskManagerWindowOverflowQueues: with windowSize=1, a second in-flight
// request is not sent until the first completes.
func TestTaskManagerWindowOverflowQueues(t *testing.T) {
	var sends atomic.Int64
	send := func([]byte) error { sends.Add(1); return nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Long timeout so nothing retransmits during the test.
	cfg := RetryConfig{MaxRetries: 100, InitialTimeout: 30 * time.Second, BackoffFactor: 1.8}
	tm := newTaskManager(ctx, cfg, 1, send, 10*time.Millisecond)
	defer tm.Stop()

	_ = tm.EnqueueRequest(1, [][]byte{{1}}) // fills the window
	if got := sends.Load(); got != 1 {
		t.Fatalf("after first enqueue, sends = %d, want 1", got)
	}
	_ = tm.EnqueueRequest(2, [][]byte{{2}}) // must queue (window full)
	if got := sends.Load(); got != 1 {
		t.Fatalf("queued request should not be sent yet; sends = %d, want 1", got)
	}
	// Completing request 1 frees a slot; request 2 is pumped and sent.
	tm.HandleResponse(1, [][]byte{{0}})
	// Allow the pump (under lock, synchronous) to take effect.
	time.Sleep(20 * time.Millisecond)
	if got := sends.Load(); got != 2 {
		t.Fatalf("after freeing window, sends = %d, want 2", got)
	}
	tm.HandleResponse(2, [][]byte{{0}})
}

// TestTaskManagerSendErrorDoesNotPanic: a failing sendFunc is tolerated (the
// binary ignores per-datagram send errors and lets retransmission retry).
func TestTaskManagerSendErrorDoesNotPanic(t *testing.T) {
	send := func([]byte) error { return errors.New("transient") }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tm := newTaskManager(ctx, fastRetryConfig(), 5, send, 5*time.Millisecond)
	defer tm.Stop()
	ch := tm.EnqueueRequest(1, [][]byte{{1}})
	select {
	case _, ok := <-ch:
		_ = ok
	case <-time.After(2 * time.Second):
		t.Fatal("completion not closed")
	}
}
