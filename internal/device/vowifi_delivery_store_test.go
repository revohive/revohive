package device

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/iniwex5/vohive/internal/db"
	"github.com/iniwex5/vowifi-go/runtimehost/messaging"
)

func TestVoWiFiDeliveryStoreMapsICCID(t *testing.T) {
	if err := db.Init(filepath.Join(t.TempDir(), "vowifi_delivery.db")); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := db.DB.Create(&db.SIMCard{ICCID: "iccid-1", IMSI: "imsi-1"}).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	store := vowifiDeliveryStore{}
	if err := store.CreateSMSDelivery(messaging.DeliveryDraft{
		MessageID: "msg-1",
		IMSI:      "imsi-1",
		DeviceID:  "dev-1",
		Peer:      "+10086",
		Content:   "hello",
		CreatedAt: now,
		Parts: []messaging.DeliveryPartDraft{{
			PartNo: 1,
			CallID: "call-1",
			RPMR:   1,
			SentAt: now,
		}},
	}); err != nil {
		t.Fatalf("CreateSMSDelivery: %v", err)
	}
	status, err := store.GetSMSDeliveryStatus("msg-1")
	if err != nil {
		t.Fatalf("GetSMSDeliveryStatus: %v", err)
	}
	if status.ICCID != "iccid-1" {
		t.Fatalf("ICCID=%q want iccid-1", status.ICCID)
	}
}
