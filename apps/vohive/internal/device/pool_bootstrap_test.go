package device

import (
	"testing"

	"github.com/iniwex5/vohive/internal/config"
	"github.com/stretchr/testify/require"
)

func TestResolveManagedQMIBootstrapAttachmentRebindsByIMEI(t *testing.T) {
	cfg := config.DeviceConfig{
		ID:            "dev-qmi-1",
		DeviceBackend: "qmi",
		ModemIMEI:     "123456789012345",
		ControlDevice: "/dev/nonexistent-control-old",
		Interface:     "wwan-old",
		USBPath:       "1-9.9",
	}
	hardware := []CompatibleModem{{
		IMEI:         "123456789012345",
		ControlPath:  "/dev/cdc-wdm-new-qmi",
		NetInterface: "wwan-new",
		USBPath:      "1-2.3",
		ATPort:       "/dev/ttyUSB-new",
		Mode:         "qmi",
	}}

	attachment, ok := resolveManagedQMIBootstrapAttachment(cfg, hardware)
	require.True(t, ok)

	rebound := applyQMIManagedAttachment(cfg, attachment)
	require.Equal(t, "/dev/cdc-wdm-new-qmi", rebound.ControlDevice)
	require.Equal(t, "/dev/cdc-wdm-new-qmi", rebound.QMIDevice)
	require.Equal(t, "wwan-new", rebound.Interface)
	require.Equal(t, "1-2.3", rebound.USBPath)
	require.Equal(t, "/dev/ttyUSB-new", rebound.ATPort)
	require.Equal(t, "/dev/ttyUSB-new", rebound.ManagePort)
}
