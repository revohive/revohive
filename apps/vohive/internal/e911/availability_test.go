package e911

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/iniwex5/vohive/internal/modem"
	"github.com/iniwex5/vowifi-go/runtimehost/carrier"
)

func TestSetupAvailableUsesNativePLMN(t *testing.T) {
	carrier.ClearCarrierOverrides()
	t.Cleanup(carrier.ClearCarrierOverrides)
	path := filepath.Join(t.TempDir(), "carrier_overrides.yaml")
	body := []byte(`
carrier_overrides:
  "310/280":
    e911:
      enabled: true
      provider: test_entitlement
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write carrier override: %v", err)
	}
	if _, err := carrier.LoadCarrierOverrides(path); err != nil {
		t.Fatalf("load carrier override: %v", err)
	}

	status := modem.DeviceStatus{
		IMSI:      "999990000000001",
		NativeMCC: "310",
		NativeMNC: "280",
	}
	if !SetupAvailable(status) {
		t.Fatal("SetupAvailable=false, want true for native 310/280")
	}
}

func TestSetupAvailableRejectsUnvalidatedExtractedCarrier(t *testing.T) {
	carrier.ClearCarrierOverrides()
	t.Cleanup(carrier.ClearCarrierOverrides)
	status := modem.DeviceStatus{
		IMSI:      "999990000000001",
		NativeMCC: "310",
		NativeMNC: "280",
	}
	if SetupAvailable(status) {
		t.Fatal("SetupAvailable=true, want false without a tested preset or explicit override")
	}
}

func TestSetupAvailableRejectsUnsupportedCarrier(t *testing.T) {
	status := modem.DeviceStatus{
		IMSI:      "460001234567890",
		NativeMCC: "460",
		NativeMNC: "00",
	}
	if SetupAvailable(status) {
		t.Fatal("SetupAvailable=true, want false for unsupported carrier")
	}
}
