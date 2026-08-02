package runtimehost

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iniwex5/vowifi-go/internal/swu"
	"github.com/iniwex5/vowifi-go/runtimehost/identity"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
	"go.uber.org/zap"
)

func TestStopHonorsContextWhileLifecycleTransactionIsActive(t *testing.T) {
	inst := &Instance{state: State{DeviceID: "dev-1", Phase: PhaseReady, TunnelReady: true}}
	if err := inst.lockLifecycle(context.Background()); err != nil {
		t.Fatalf("lockLifecycle: %v", err)
	}
	defer inst.unlockLifecycle()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	startedAt := time.Now()
	err := inst.Stop(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Stop error = %v, want context deadline", err)
	}
	if elapsed := time.Since(startedAt); elapsed > time.Second {
		t.Fatalf("Stop ignored context while waiting for lifecycle transaction: %v", elapsed)
	}
	if state := inst.State(); state.Phase != PhaseStopped || state.TunnelReady {
		t.Fatalf("timed-out Stop did not revoke the runtime first: %+v", state)
	}
}

func TestStopRevokesSWUWhileRebindFinishesAfterDeadline(t *testing.T) {
	oldFactory := newIMSServiceForStart
	t.Cleanup(func() { newIMSServiceForStart = oldFactory })
	startEntered := make(chan struct{})
	startRelease := make(chan struct{})
	replacement := &runtimeHostRebindTestService{startEntered: startEntered, startRelease: startRelease}
	newIMSServiceForStart = func(StartRequest, *identity.PreparedSession, *swu.Config, *swu.Session) (messaging.Service, error) {
		return replacement, nil
	}

	session := swu.NewSession(&swu.Config{}, zap.NewNop())
	oldService := &runtimeHostRebindTestService{}
	inst := &Instance{
		state:      State{DeviceID: "dev-1", Phase: PhaseReady, TunnelReady: true},
		service:    oldService,
		swuSession: session,
	}
	rebindDone := make(chan error, 1)
	go func() {
		rebindDone <- inst.rebindIMSAfterSWuNetworkChange(
			context.Background(),
			StartRequest{DeviceID: "dev-1", TraceID: "trace-stop-during-rebind"},
			&identity.PreparedSession{},
			&swu.Config{},
			session,
			swu.InnerNetworkChange{},
		)
	}()
	select {
	case <-startEntered:
	case <-time.After(time.Second):
		t.Fatal("replacement IMS did not reach Start")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := inst.Stop(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Stop error = %v, want context deadline while replacement Start is blocked", err)
	}
	if state := inst.State(); state.Phase != PhaseStopped || state.TunnelReady {
		t.Fatalf("Stop did not revoke runtime state before waiting for rebind: %+v", state)
	}
	if inst.swuSession != nil || inst.Service() != nil {
		t.Fatal("Stop retained SWu or IMS ownership after its deadline")
	}

	close(startRelease)
	select {
	case err := <-rebindDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("rebind error after Stop = %v, want canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("rebind did not finish after replacement Start was released")
	}
	if _, networkCloses, closes := replacement.snapshot(); networkCloses != 1 || closes != 0 {
		t.Fatalf("replacement cleanup network=%d normal=%d", networkCloses, closes)
	}
}

func TestStopPublishesAfterReleasingLifecycleTransaction(t *testing.T) {
	inst := &Instance{state: State{DeviceID: "dev-1", Phase: PhaseReady, TunnelReady: true, UpdatedAt: time.Now()}}
	reentered := make(chan error, 1)
	inst.AddObserver(ObserverFunc(func(ctx context.Context, event Event) {
		if event.State.Phase == PhaseStopped {
			reentered <- inst.Stop(ctx)
		}
	}))

	done := make(chan error, 1)
	go func() { done <- inst.Stop(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Stop deadlocked while publishing the stopped state")
	}
	select {
	case err := <-reentered:
		if err != nil {
			t.Fatalf("reentrant Stop: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("observer could not reenter Stop after lifecycle unlock")
	}
}
