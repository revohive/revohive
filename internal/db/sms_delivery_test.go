package db

import (
	"path/filepath"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestUpsertSMSDeliveryPartUsesCompositeUniqueKey(t *testing.T) {
	if err := Init(filepath.Join(t.TempDir(), "sms_delivery.db")); err != nil {
		t.Fatalf("Init: %v", err)
	}
	now := time.Now()
	if err := CreateSMSDelivery("msg-1", "imsi-1", "dev-1", "+10086", "hello", 1, now); err != nil {
		t.Fatalf("CreateSMSDelivery: %v", err)
	}
	if err := UpsertSMSDeliveryPart("msg-1", 1, "call-1", 1, SMSDeliveryPartStatePending, now); err != nil {
		t.Fatalf("first UpsertSMSDeliveryPart: %v", err)
	}
	if err := UpsertSMSDeliveryPart("msg-1", 1, "call-2", 2, SMSDeliveryPartStateAcked, now.Add(time.Second)); err != nil {
		t.Fatalf("second UpsertSMSDeliveryPart: %v", err)
	}

	var parts []SMSDeliveryPart
	if err := DB.Where("message_id = ? AND part_no = ?", "msg-1", 1).Find(&parts).Error; err != nil {
		t.Fatal(err)
	}
	if len(parts) != 1 || parts[0].CallID != "call-2" || parts[0].RPMR != 2 || parts[0].State != SMSDeliveryPartStateAcked {
		t.Fatalf("parts=%+v", parts)
	}
	assertSMSDeliveryPartUniqueIndex(t, DB)
}

func TestInitMigratesLegacySMSDeliveryPartIndex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	dialector, err := openSQLiteDialector("modernc", path)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := gorm.Open(dialector, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE sms_delivery_part (id INTEGER PRIMARY KEY AUTOINCREMENT, message_id TEXT, part_no INTEGER, call_id TEXT, updated_at DATETIME)`,
		`CREATE INDEX idx_sms_delivery_part_mid_no ON sms_delivery_part(message_id, part_no)`,
		`INSERT INTO sms_delivery_part(message_id, part_no, call_id, updated_at) VALUES ('msg-legacy', 1, 'old-call', '2026-01-01T00:00:00Z')`,
		`INSERT INTO sms_delivery_part(message_id, part_no, call_id, updated_at) VALUES ('msg-legacy', 1, 'new-call', '2026-01-02T00:00:00Z')`,
	} {
		if err := legacy.Exec(stmt).Error; err != nil {
			t.Fatalf("legacy setup %q: %v", stmt, err)
		}
	}
	if sqlDB, err := legacy.DB(); err == nil {
		_ = sqlDB.Close()
	}

	if err := Init(path); err != nil {
		t.Fatalf("Init legacy DB: %v", err)
	}
	var parts []SMSDeliveryPart
	if err := DB.Where("message_id = ? AND part_no = ?", "msg-legacy", 1).Find(&parts).Error; err != nil {
		t.Fatal(err)
	}
	if len(parts) != 1 || parts[0].CallID != "new-call" {
		t.Fatalf("migrated parts=%+v", parts)
	}
	assertSMSDeliveryPartUniqueIndex(t, DB)
	if err := UpsertSMSDeliveryPart("msg-legacy", 1, "updated-call", 7, SMSDeliveryPartStatePending, time.Now()); err != nil {
		t.Fatalf("UpsertSMSDeliveryPart after migration: %v", err)
	}
}

func assertSMSDeliveryPartUniqueIndex(t *testing.T, tx *gorm.DB) {
	t.Helper()
	type indexRow struct {
		Name   string `gorm:"column:name"`
		Unique int    `gorm:"column:unique"`
	}
	var indexes []indexRow
	if err := tx.Raw(`PRAGMA index_list('sms_delivery_part')`).Scan(&indexes).Error; err != nil {
		t.Fatal(err)
	}
	for _, index := range indexes {
		if index.Name == smsDeliveryPartUniqueIndex && index.Unique == 1 {
			return
		}
	}
	t.Fatalf("unique index %q not found: %+v", smsDeliveryPartUniqueIndex, indexes)
}
