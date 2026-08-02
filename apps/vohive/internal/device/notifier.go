package device

import (
	"strings"
	"time"

	"github.com/iniwex5/vohive/internal/db"
)

type SMSNotification struct {
	DeviceID string
	From     string
	To       string
	Text     string
	Source   string
	Time     time.Time
}

// Notifier 定义了设备池需要的事件通知接口，
// 用于解耦具体的通知实现（如 Telegram 或 Webhook）
type Notifier interface {
	NotifySMS(notification SMSNotification)
	NotifyIPRotated(deviceID, oldIP, newIP string, duration time.Duration)
	NotifyRaw(msg string)
}

func (p *Pool) localPhoneForDevice(deviceID string) string {
	if p == nil {
		return ""
	}
	worker := p.GetWorker(strings.TrimSpace(deviceID))
	if worker == nil {
		return ""
	}
	imsi := strings.TrimSpace(worker.GetCachedIMSI())
	if imsi == "" {
		return ""
	}
	phone, _ := db.GetSIMCardPhoneNumberByIMSI(imsi)
	return strings.TrimSpace(phone)
}
