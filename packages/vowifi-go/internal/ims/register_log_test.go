package ims

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestLogREGISTERResponseDoesNotWritePlaintextResponse(t *testing.T) {
	core, logs := observer.New(zap.InfoLevel)
	svc := &Service{
		serviceIdentity: serviceIdentity{
			deviceID: "dev-log",
			traceID:  "trace-log",
		},
		serviceDependencies: serviceDependencies{
			logger: zap.New(core),
		},
	}
	res := sip.NewResponse(sip.StatusUnauthorized, "Unauthorized")
	res.AppendHeader(sip.NewHeader("WWW-Authenticate", "Digest nonce=\"secret-nonce\""))
	res.AppendHeader(sip.NewHeader("Warning", "399 pcscf.example \"secret-warning\""))
	res.AppendHeader(sip.NewHeader("Reason", "Q.850;cause=21;text=\"secret-reason\""))
	res.AppendHeader(sip.NewHeader("Security-Server", "ipsec-3gpp;alg=hmac-sha-1-96"))
	res.SetBody([]byte("secret-response-body"))

	svc.logREGISTERResponse(registerInitial, 1, false, res, time.Millisecond)

	entries := logs.FilterMessage("IMS REGISTER 响应").All()
	if len(entries) != 1 {
		t.Fatalf("REGISTER response log entries = %d, want 1", len(entries))
	}
	fields := entries[0].ContextMap()
	if _, ok := fields["res_raw"]; ok {
		t.Fatalf("REGISTER response log retained res_raw: %+v", fields)
	}
	encodedFields := fmt.Sprint(fields)
	for _, secret := range []string{"secret-nonce", "secret-warning", "secret-reason", "secret-response-body"} {
		if strings.Contains(encodedFields, secret) {
			t.Fatalf("REGISTER response log contains %q: %s", secret, encodedFields)
		}
	}
	if fields["code"] != int64(sip.StatusUnauthorized) {
		t.Fatalf("code = %#v", fields["code"])
	}
	if fields["warning_count"] != int64(1) || fields["reason_header_count"] != int64(1) {
		t.Fatalf("safe rejection metadata = %+v", fields)
	}
	if fields["body_bytes"] != int64(len("secret-response-body")) {
		t.Fatalf("body_bytes = %#v", fields["body_bytes"])
	}
}
