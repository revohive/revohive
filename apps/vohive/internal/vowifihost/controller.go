package vowifihost

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/iniwex5/vohive/pkg/logger"
)

type LifecycleCommandKind int

const (
	LifecycleCommandEnable LifecycleCommandKind = iota + 1
	LifecycleCommandDisable
	LifecycleCommandRestart
	LifecycleCommandRecover
	LifecycleCommandSwitchBegin
	LifecycleCommandSwitchEnd
)

func (k LifecycleCommandKind) String() string {
	switch k {
	case LifecycleCommandEnable:
		return "enable"
	case LifecycleCommandDisable:
		return "disable"
	case LifecycleCommandRestart:
		return "restart"
	case LifecycleCommandRecover:
		return "recover"
	case LifecycleCommandSwitchBegin:
		return "switch_begin"
	case LifecycleCommandSwitchEnd:
		return "switch_end"
	default:
		return fmt.Sprintf("unknown(%d)", int(k))
	}
}

type LifecycleCommand struct {
	DeviceID           string
	Kind               LifecycleCommandKind
	Reason             string
	OverrideEPDG       string
	RestoreRadio       bool
	AllowSwitch        bool
	RuntimeInvalidated bool
	Generation         uint64
}

type LifecycleControllerOptions struct {
	IsActive func(deviceID string) bool
	Run      func(context.Context, LifecycleCommand) error
}

type LifecycleController struct {
	mu                sync.Mutex
	devices           map[string]*deviceLifecycle
	isActive          func(deviceID string) bool
	run               func(context.Context, LifecycleCommand) error
	TestRun           func(context.Context, LifecycleCommand) error
	RecoverRunForTest func(context.Context, string, string, string) error
}

type deviceLifecycle struct {
	runMu        sync.Mutex
	generationMu sync.Mutex
	generation   uint64
	pending      int
	latestIntent LifecycleCommandKind
	runCancel    context.CancelFunc
	runCancelSeq uint64
}

type lifecycleSubmission struct {
	ctx       context.Context
	lifecycle *deviceLifecycle
	cmd       LifecycleCommand
}

func NewLifecycleController(options ...LifecycleControllerOptions) *LifecycleController {
	c := &LifecycleController{devices: make(map[string]*deviceLifecycle)}
	if len(options) > 0 {
		c.isActive = options[0].IsActive
		c.run = options[0].Run
	}
	return c
}

func (c *LifecycleController) SetRunForTest(fn func(context.Context, LifecycleCommand) error) {
	if c == nil {
		return
	}
	c.TestRun = fn
}

func (c *LifecycleController) SetRecoverRunForTest(fn func(context.Context, string, string, string) error) {
	if c == nil {
		return
	}
	c.RecoverRunForTest = fn
}

func (c *LifecycleController) Submit(ctx context.Context, cmd LifecycleCommand) error {
	submission, err := c.prepareSubmission(ctx, cmd)
	if err != nil || submission == nil {
		return err
	}
	return c.executeSubmission(submission)
}

// SubmitAsync records command ordering and preemption synchronously, then runs
// the potentially long transition in the background. This lets an API return
// without waiting for IKE retransmissions while preserving last-intent-wins
// ordering against a disable submitted immediately afterwards.
func (c *LifecycleController) SubmitAsync(ctx context.Context, cmd LifecycleCommand, onResult func(error)) error {
	submission, err := c.prepareSubmission(ctx, cmd)
	if err != nil {
		return err
	}
	if submission == nil {
		if onResult != nil {
			onResult(nil)
		}
		return nil
	}
	go func() {
		runErr := c.executeSubmission(submission)
		if onResult != nil {
			onResult(runErr)
		}
	}()
	return nil
}

func (c *LifecycleController) prepareSubmission(ctx context.Context, cmd LifecycleCommand) (*lifecycleSubmission, error) {
	if c == nil {
		return nil, fmt.Errorf("vowifi lifecycle controller is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.DeviceID = strings.TrimSpace(cmd.DeviceID)
	if cmd.DeviceID == "" {
		return nil, fmt.Errorf("vowifi lifecycle command device_id is empty")
	}
	if cmd.Kind == 0 {
		return nil, fmt.Errorf("vowifi lifecycle command kind is empty")
	}

	lifecycle := c.device(cmd.DeviceID)
	if c.commandGenerationStale(lifecycle, cmd) {
		c.logStaleCommand(lifecycle, cmd)
		return nil, nil
	}
	activeDuplicate := cmd.Kind == LifecycleCommandEnable && cmd.Generation == 0 && c.isActive != nil && c.isActive(cmd.DeviceID)
	var accepted bool
	cmd, accepted = c.beginSubmission(lifecycle, cmd, activeDuplicate)
	if !accepted {
		logger.Debug("忽略重复 VoWiFi enable 命令",
			"device", cmd.DeviceID,
			"reason", strings.TrimSpace(cmd.Reason),
			"current_generation", c.currentGeneration(lifecycle))
		return nil, nil
	}

	// Destructive transitions must interrupt a cooperative in-flight start
	// immediately. They still acquire runMu below, so modem/radio cleanup never
	// overlaps the canceled start's unwind path.
	if lifecycleCommandPreemptsActiveRun(cmd.Kind) {
		c.cancelActiveRunIfCurrent(lifecycle, cmd.Generation)
	}
	return &lifecycleSubmission{ctx: ctx, lifecycle: lifecycle, cmd: cmd}, nil
}

func (c *LifecycleController) executeSubmission(submission *lifecycleSubmission) error {
	if c == nil || submission == nil || submission.lifecycle == nil {
		return fmt.Errorf("vowifi lifecycle submission is nil")
	}
	lifecycle := submission.lifecycle
	cmd := submission.cmd
	defer c.finishSubmission(lifecycle)

	lifecycle.runMu.Lock()
	defer lifecycle.runMu.Unlock()

	if c.commandGenerationStale(lifecycle, cmd) {
		c.logStaleCommand(lifecycle, cmd)
		return nil
	}

	if cmd.Kind == LifecycleCommandEnable && c.isActive != nil && c.isActive(cmd.DeviceID) {
		logger.Debug("忽略重复 VoWiFi enable 命令",
			"device", cmd.DeviceID,
			"reason", strings.TrimSpace(cmd.Reason),
			"current_generation", c.currentGeneration(lifecycle))
		return nil
	}

	runCtx, clearRun := c.bindRunContext(submission.ctx, lifecycle)
	defer clearRun()
	return c.runCommand(runCtx, cmd)
}

func (c *LifecycleController) beginSubmission(lifecycle *deviceLifecycle, cmd LifecycleCommand, activeDuplicate bool) (LifecycleCommand, bool) {
	if lifecycle == nil {
		return cmd, true
	}
	lifecycle.generationMu.Lock()
	defer lifecycle.generationMu.Unlock()
	plainEnable := cmd.Kind == LifecycleCommandEnable && cmd.Generation == 0
	if plainEnable {
		// Collapse repeated enables while one is queued/running. An enable that
		// follows disable/restart/switch is different: it is the newest user
		// intent and must survive the intervening teardown.
		if !activeDuplicate && lifecycle.pending > 0 && lifecycle.latestIntent == LifecycleCommandEnable {
			return cmd, false
		}
		if activeDuplicate && !lifecycleCommandPreemptsActiveRun(lifecycle.latestIntent) {
			return cmd, false
		}
	}
	if cmd.Generation == 0 && lifecycleCommandAdvancesGeneration(cmd) {
		lifecycle.generation++
		cmd.Generation = lifecycle.generation
		lifecycle.latestIntent = cmd.Kind
	} else if cmd.Generation != 0 && lifecycle.generation == 0 {
		lifecycle.generation = cmd.Generation
	}
	lifecycle.pending++
	return cmd, true
}

func (c *LifecycleController) finishSubmission(lifecycle *deviceLifecycle) {
	if lifecycle == nil {
		return
	}
	lifecycle.generationMu.Lock()
	if lifecycle.pending > 0 {
		lifecycle.pending--
	}
	if lifecycle.pending == 0 {
		lifecycle.latestIntent = 0
	}
	lifecycle.generationMu.Unlock()
}

func lifecycleCommandAdvancesGeneration(cmd LifecycleCommand) bool {
	switch cmd.Kind {
	case LifecycleCommandEnable,
		LifecycleCommandDisable,
		LifecycleCommandRestart,
		LifecycleCommandRecover,
		LifecycleCommandSwitchBegin:
		return true
	case LifecycleCommandSwitchEnd:
		return cmd.RestoreRadio
	default:
		return false
	}
}

func lifecycleCommandPreemptsActiveRun(kind LifecycleCommandKind) bool {
	switch kind {
	case LifecycleCommandDisable, LifecycleCommandRestart, LifecycleCommandSwitchBegin:
		return true
	default:
		return false
	}
}

func (c *LifecycleController) logStaleCommand(lifecycle *deviceLifecycle, cmd LifecycleCommand) {
	logger.Debug("忽略过期 VoWiFi lifecycle 命令",
		"device", cmd.DeviceID,
		"kind", cmd.Kind.String(),
		"command_generation", cmd.Generation,
		"current_generation", c.currentGeneration(lifecycle),
		"reason", strings.TrimSpace(cmd.Reason))
}

func (c *LifecycleController) runCommand(ctx context.Context, cmd LifecycleCommand) error {
	if c.TestRun != nil {
		return c.TestRun(ctx, cmd)
	}
	if cmd.Kind == LifecycleCommandRecover && c.RecoverRunForTest != nil {
		return c.RecoverRunForTest(ctx, cmd.DeviceID, cmd.Reason, cmd.OverrideEPDG)
	}
	if c.run == nil {
		return fmt.Errorf("vowifi lifecycle controller run callback is nil")
	}
	return c.run(ctx, cmd)
}

func (c *LifecycleController) NextGeneration(deviceID string) uint64 {
	if c == nil {
		return 0
	}
	trimmed := strings.TrimSpace(deviceID)
	if trimmed == "" {
		return 0
	}
	lifecycle := c.device(trimmed)
	return c.nextGeneration(lifecycle)
}

func (c *LifecycleController) CurrentGeneration(deviceID string) uint64 {
	if c == nil {
		return 0
	}
	trimmed := strings.TrimSpace(deviceID)
	if trimmed == "" {
		return 0
	}
	lifecycle := c.device(trimmed)
	return c.currentGeneration(lifecycle)
}

func (c *LifecycleController) nextGeneration(lifecycle *deviceLifecycle) uint64 {
	if c == nil || lifecycle == nil {
		return 0
	}
	lifecycle.generationMu.Lock()
	defer lifecycle.generationMu.Unlock()
	lifecycle.generation++
	return lifecycle.generation
}

func (c *LifecycleController) currentGeneration(lifecycle *deviceLifecycle) uint64 {
	if c == nil || lifecycle == nil {
		return 0
	}
	lifecycle.generationMu.Lock()
	defer lifecycle.generationMu.Unlock()
	return lifecycle.generation
}

func (c *LifecycleController) bindRunContext(ctx context.Context, lifecycle *deviceLifecycle) (context.Context, func()) {
	if ctx == nil {
		ctx = context.Background()
	}
	if lifecycle == nil {
		return ctx, func() {}
	}
	runCtx, cancel := context.WithCancel(ctx)
	lifecycle.generationMu.Lock()
	lifecycle.runCancelSeq++
	seq := lifecycle.runCancelSeq
	lifecycle.runCancel = cancel
	lifecycle.generationMu.Unlock()
	return runCtx, func() {
		lifecycle.generationMu.Lock()
		if lifecycle.runCancelSeq == seq {
			lifecycle.runCancel = nil
		}
		lifecycle.generationMu.Unlock()
	}
}

func (c *LifecycleController) cancelActiveRunIfCurrent(lifecycle *deviceLifecycle, generation uint64) {
	if lifecycle == nil {
		return
	}
	lifecycle.generationMu.Lock()
	if generation != 0 && lifecycle.generation != generation {
		lifecycle.generationMu.Unlock()
		return
	}
	cancel := lifecycle.runCancel
	lifecycle.generationMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *LifecycleController) commandGenerationStale(lifecycle *deviceLifecycle, cmd LifecycleCommand) bool {
	if c == nil || lifecycle == nil || cmd.Generation == 0 {
		return false
	}
	current := c.currentGeneration(lifecycle)
	return current != 0 && cmd.Generation != current
}

func (c *LifecycleController) device(deviceID string) *deviceLifecycle {
	deviceID = strings.TrimSpace(deviceID)
	c.mu.Lock()
	defer c.mu.Unlock()
	if lifecycle := c.devices[deviceID]; lifecycle != nil {
		return lifecycle
	}
	lifecycle := &deviceLifecycle{}
	c.devices[deviceID] = lifecycle
	return lifecycle
}
