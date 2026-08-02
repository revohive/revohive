package runtimehost

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"
)

var (
	ErrNotImplemented = errors.New("vowifi-go runtimehost: not implemented")
	ErrAPDUBusy       = errors.New("apdu busy")
)

type traceIDKey struct{}

var loggerMu sync.RWMutex

var runtimeLogger *zap.Logger

func SetLogger(l *zap.Logger) {
	loggerMu.Lock()
	runtimeLogger = l
	loggerMu.Unlock()
}

func currentLogger() *zap.Logger {
	loggerMu.RLock()
	defer loggerMu.RUnlock()
	if runtimeLogger == nil {
		return zap.NewNop()
	}
	return runtimeLogger
}

func NewTraceID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func WithTraceID(ctx context.Context, id string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, traceIDKey{}, id)
}

func TraceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(traceIDKey{}).(string)
	return v
}
