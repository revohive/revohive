package vowifihost

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestLifecycleControllerEnableKeepsRunContextAliveAfterSubmitReturns(t *testing.T) {
	c := NewLifecycleController()

	var enableCtx context.Context
	c.TestRun = func(ctx context.Context, cmd LifecycleCommand) error {
		if cmd.Kind != LifecycleCommandEnable {
			t.Fatalf("command kind = %s, want enable", cmd.Kind.String())
		}
		enableCtx = ctx
		return nil
	}

	if err := c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandEnable}); err != nil {
		t.Fatalf("Submit() error = %v", err)
	}
	if enableCtx == nil {
		t.Fatal("enable context was not captured")
	}

	select {
	case <-enableCtx.Done():
		t.Fatalf("enable context was canceled after successful Submit: %v", enableCtx.Err())
	default:
	}
}

func TestLifecycleControllerSubmitAsyncReturnsBeforeEnableCompletes(t *testing.T) {
	c := NewLifecycleController()

	started := make(chan struct{})
	release := make(chan struct{})
	result := make(chan error, 1)
	c.TestRun = func(_ context.Context, cmd LifecycleCommand) error {
		if cmd.Kind != LifecycleCommandEnable {
			t.Fatalf("command kind = %s, want enable", cmd.Kind.String())
		}
		close(started)
		<-release
		return nil
	}

	if err := c.SubmitAsync(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandEnable}, func(err error) {
		result <- err
	}); err != nil {
		t.Fatalf("SubmitAsync() error = %v", err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("asynchronous enable did not start")
	}
	select {
	case err := <-result:
		t.Fatalf("SubmitAsync callback ran before enable completed: %v", err)
	default:
	}

	close(release)
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("SubmitAsync result = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SubmitAsync callback did not run")
	}
}

func TestLifecycleControllerCoalescesEnableWhileEnablePending(t *testing.T) {
	c := NewLifecycleController()

	started := make(chan struct{})
	release := make(chan struct{})
	result := make(chan error, 1)
	c.TestRun = func(_ context.Context, cmd LifecycleCommand) error {
		if cmd.Kind != LifecycleCommandEnable {
			t.Fatalf("command kind = %s, want enable", cmd.Kind.String())
		}
		close(started)
		<-release
		return nil
	}
	if err := c.SubmitAsync(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandEnable}, func(err error) {
		result <- err
	}); err != nil {
		t.Fatalf("first SubmitAsync() error = %v", err)
	}
	<-started
	generation := c.CurrentGeneration("dev-1")
	if err := c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandEnable}); err != nil {
		t.Fatalf("duplicate Submit() error = %v", err)
	}
	if got := c.CurrentGeneration("dev-1"); got != generation {
		t.Fatalf("duplicate enable generation = %d, want unchanged %d", got, generation)
	}

	close(release)
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("first enable result = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("first enable did not finish")
	}
}

func TestLifecycleControllerDisableSupersedesAsyncEnable(t *testing.T) {
	c := NewLifecycleController()

	started := make(chan LifecycleCommand, 2)
	result := make(chan error, 1)
	c.TestRun = func(ctx context.Context, cmd LifecycleCommand) error {
		started <- cmd
		if cmd.Kind == LifecycleCommandEnable {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}

	if err := c.SubmitAsync(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandEnable}, func(err error) {
		result <- err
	}); err != nil {
		t.Fatalf("SubmitAsync() error = %v", err)
	}
	select {
	case cmd := <-started:
		if cmd.Kind != LifecycleCommandEnable {
			t.Fatalf("first command = %s, want enable", cmd.Kind.String())
		}
	case <-time.After(time.Second):
		t.Fatal("asynchronous enable did not start")
	}

	if err := c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandDisable}); err != nil {
		t.Fatalf("disable Submit() error = %v", err)
	}
	select {
	case cmd := <-started:
		if cmd.Kind != LifecycleCommandDisable {
			t.Fatalf("second command = %s, want disable", cmd.Kind.String())
		}
	case <-time.After(time.Second):
		t.Fatal("disable did not run")
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("asynchronous enable result = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled asynchronous enable did not finish")
	}
}

func TestLifecycleControllerSwitchBeginPreemptsInFlightEnable(t *testing.T) {
	c := NewLifecycleController()

	started := make(chan LifecycleCommand, 2)
	done := make(chan error, 2)

	c.TestRun = func(ctx context.Context, cmd LifecycleCommand) error {
		started <- cmd
		if cmd.Kind == LifecycleCommandEnable {
			<-ctx.Done()
		}
		return nil
	}

	go func() {
		done <- c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandEnable})
	}()

	var enableCmd LifecycleCommand
	select {
	case enableCmd = <-started:
		if enableCmd.Kind != LifecycleCommandEnable {
			t.Fatalf("first command = %s, want enable", enableCmd.Kind.String())
		}
	case <-time.After(time.Second):
		t.Fatal("enable command did not start")
	}

	go func() {
		done <- c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandSwitchBegin})
	}()

	var switchCmd LifecycleCommand
	select {
	case switchCmd = <-started:
		if switchCmd.Kind != LifecycleCommandSwitchBegin {
			t.Fatalf("preempting command = %s, want switch_begin", switchCmd.Kind.String())
		}
	case <-time.After(150 * time.Millisecond):
		t.Fatal("switch_begin did not preempt in-flight enable")
	}

	if switchCmd.Generation <= enableCmd.Generation {
		t.Fatalf("switch_begin generation = %d, want > in-flight enable generation %d", switchCmd.Generation, enableCmd.Generation)
	}

	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("submit returned error: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for submit to finish")
		}
	}
}

func TestLifecycleControllerDisableCancelsStartBeforeSerializedTeardown(t *testing.T) {
	c := NewLifecycleController()

	started := make(chan LifecycleCommand, 2)
	enableCanceled := make(chan struct{})
	releaseEnableCleanup := make(chan struct{})
	done := make(chan error, 2)

	c.TestRun = func(ctx context.Context, cmd LifecycleCommand) error {
		started <- cmd
		if cmd.Kind == LifecycleCommandEnable {
			<-ctx.Done()
			close(enableCanceled)
			<-releaseEnableCleanup
		}
		return nil
	}

	go func() {
		done <- c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandEnable})
	}()

	var enableCmd LifecycleCommand
	select {
	case enableCmd = <-started:
		if enableCmd.Kind != LifecycleCommandEnable {
			t.Fatalf("first command = %s, want enable", enableCmd.Kind.String())
		}
	case <-time.After(time.Second):
		t.Fatal("enable command did not start")
	}

	go func() {
		done <- c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandDisable})
	}()

	select {
	case <-enableCanceled:
	case <-time.After(150 * time.Millisecond):
		t.Fatal("disable did not cancel in-flight enable")
	}

	select {
	case cmd := <-started:
		t.Fatalf("%s ran concurrently with canceled enable cleanup", cmd.Kind.String())
	case <-time.After(50 * time.Millisecond):
	}

	close(releaseEnableCleanup)
	var disableCmd LifecycleCommand
	select {
	case disableCmd = <-started:
		if disableCmd.Kind != LifecycleCommandDisable {
			t.Fatalf("second command = %s, want disable", disableCmd.Kind.String())
		}
	case <-time.After(time.Second):
		t.Fatal("disable did not run after enable cleanup")
	}
	if disableCmd.Generation <= enableCmd.Generation {
		t.Fatalf("disable generation = %d, want > in-flight enable generation %d", disableCmd.Generation, enableCmd.Generation)
	}

	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("submit returned error: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for submit to finish")
		}
	}
}

func TestLifecycleControllerDisableInvalidatesQueuedRecover(t *testing.T) {
	c := NewLifecycleController()

	started := make(chan LifecycleCommand, 3)
	done := make(chan error, 3)
	c.TestRun = func(ctx context.Context, cmd LifecycleCommand) error {
		started <- cmd
		if cmd.Kind == LifecycleCommandEnable {
			<-ctx.Done()
		}
		return nil
	}

	go func() {
		done <- c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandEnable})
	}()
	first := <-started

	go func() {
		done <- c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandRecover})
	}()
	waitForLifecycleGeneration(t, c, "dev-1", first.Generation+1)

	go func() {
		done <- c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandDisable})
	}()
	waitForLifecycleGeneration(t, c, "dev-1", first.Generation+2)

	select {
	case cmd := <-started:
		if cmd.Kind != LifecycleCommandDisable {
			t.Fatalf("command after canceled enable = %s, want disable", cmd.Kind.String())
		}
	case <-time.After(time.Second):
		t.Fatal("disable command did not run")
	}

	for i := 0; i < 3; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("submit returned error: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for submit to finish")
		}
	}
	select {
	case cmd := <-started:
		t.Fatalf("stale queued command unexpectedly ran: %s", cmd.Kind.String())
	default:
	}
}

func TestLifecycleControllerEnableSubmittedDuringTeardownRunsAfterRuntimeStops(t *testing.T) {
	var active atomic.Bool
	active.Store(true)
	c := NewLifecycleController(LifecycleControllerOptions{
		IsActive: func(string) bool { return active.Load() },
	})

	started := make(chan LifecycleCommand, 2)
	releaseDisable := make(chan struct{})
	done := make(chan error, 2)
	c.TestRun = func(_ context.Context, cmd LifecycleCommand) error {
		started <- cmd
		if cmd.Kind == LifecycleCommandDisable {
			<-releaseDisable
			active.Store(false)
		}
		return nil
	}

	go func() {
		done <- c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandDisable})
	}()
	select {
	case cmd := <-started:
		if cmd.Kind != LifecycleCommandDisable {
			t.Fatalf("first command = %s, want disable", cmd.Kind.String())
		}
	case <-time.After(time.Second):
		t.Fatal("disable command did not start")
	}

	go func() {
		done <- c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandEnable})
	}()
	waitForLifecycleGeneration(t, c, "dev-1", 2)
	close(releaseDisable)

	select {
	case cmd := <-started:
		if cmd.Kind != LifecycleCommandEnable {
			t.Fatalf("second command = %s, want enable", cmd.Kind.String())
		}
	case <-time.After(time.Second):
		t.Fatal("enable submitted during teardown was lost")
	}

	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("submit returned error: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for submit to finish")
		}
	}
}

func waitForLifecycleGeneration(t *testing.T, c *LifecycleController, deviceID string, want uint64) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if c.CurrentGeneration(deviceID) >= want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("lifecycle generation = %d, want at least %d", c.CurrentGeneration(deviceID), want)
}

func TestLifecycleControllerRestartPreemptsInFlightEnable(t *testing.T) {
	c := NewLifecycleController()

	started := make(chan LifecycleCommand, 2)
	done := make(chan error, 2)

	c.TestRun = func(ctx context.Context, cmd LifecycleCommand) error {
		started <- cmd
		if cmd.Kind == LifecycleCommandEnable {
			<-ctx.Done()
		}
		return nil
	}

	go func() {
		done <- c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandEnable})
	}()

	var enableCmd LifecycleCommand
	select {
	case enableCmd = <-started:
		if enableCmd.Kind != LifecycleCommandEnable {
			t.Fatalf("first command = %s, want enable", enableCmd.Kind.String())
		}
	case <-time.After(time.Second):
		t.Fatal("enable command did not start")
	}

	go func() {
		done <- c.Submit(context.Background(), LifecycleCommand{DeviceID: "dev-1", Kind: LifecycleCommandRestart})
	}()

	var restartCmd LifecycleCommand
	select {
	case restartCmd = <-started:
		if restartCmd.Kind != LifecycleCommandRestart {
			t.Fatalf("preempting command = %s, want restart", restartCmd.Kind.String())
		}
	case <-time.After(150 * time.Millisecond):
		t.Fatal("restart did not preempt in-flight enable")
	}

	if restartCmd.Generation <= enableCmd.Generation {
		t.Fatalf("restart generation = %d, want > in-flight enable generation %d", restartCmd.Generation, enableCmd.Generation)
	}

	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("submit returned error: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for submit to finish")
		}
	}
}
