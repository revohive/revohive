package db

import (
	"path/filepath"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestCreateSMSDeliveryAtomicallyCreatesParentAndParts(t *testing.T) {
	if err := Init(filepath.Join(t.TempDir(), "sms_delivery.db")); err != nil {
		t.Fatalf("Init: %v", err)
	}
	now := time.Now()
	if err := CreateSMSDelivery(SMSDelivery{
		MessageID: "msg-1",
		IMSI:      "imsi-1",
		DeviceID:  "dev-1",
		Peer:      "+10086",
		Content:   "hello",
		CreatedAt: now,
	}, []SMSDeliveryPart{
		{PartNo: 1, CallID: "call-1", RPMR: 1, SentAt: now},
		{PartNo: 2, CallID: "call-2", RPMR: 2, SentAt: now},
	}); err != nil {
		t.Fatalf("CreateSMSDelivery: %v", err)
	}

	var parts []SMSDeliveryPart
	if err := DB.Where("message_id = ?", "msg-1").Order("part_no").Find(&parts).Error; err != nil {
		t.Fatal(err)
	}
	if len(parts) != 2 || parts[0].CallID != "call-1" || parts[1].CallID != "call-2" || parts[0].State != SMSDeliveryPartStatePending || parts[1].State != SMSDeliveryPartStatePending {
		t.Fatalf("parts=%+v", parts)
	}
	var delivery SMSDelivery
	if err := DB.First(&delivery, "message_id = ?", "msg-1").Error; err != nil {
		t.Fatal(err)
	}
	if delivery.PartsTotal != 2 || delivery.State != SMSDeliveryStatePending {
		t.Fatalf("delivery=%+v", delivery)
	}
	assertSMSDeliveryPartUniqueIndex(t, DB)
}

func TestCreateSMSDeliveryRollsBackParentWhenPartInsertFails(t *testing.T) {
	if err := Init(filepath.Join(t.TempDir(), "sms_delivery_create_rollback.db")); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := DB.Exec(`
CREATE TRIGGER fail_sms_delivery_part_insert
BEFORE INSERT ON sms_delivery_part
BEGIN
	SELECT RAISE(ABORT, 'injected part insert failure');
END`).Error; err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	now := time.Now()
	err := CreateSMSDelivery(
		SMSDelivery{MessageID: "msg-rollback", IMSI: "imsi-1", DeviceID: "dev-1", Peer: "+10086", Content: "hello", CreatedAt: now},
		[]SMSDeliveryPart{{PartNo: 1, CallID: "call-1", RPMR: 1, SentAt: now}},
	)
	if err == nil {
		t.Fatal("CreateSMSDelivery succeeded despite injected part failure")
	}
	var parents int64
	if err := DB.Model(&SMSDelivery{}).Where("message_id = ?", "msg-rollback").Count(&parents).Error; err != nil {
		t.Fatal(err)
	}
	if parents != 0 {
		t.Fatalf("parent rows=%d want 0 after rollback", parents)
	}
}

func TestApplySMSDeliveryPartReportAtomicallyRecomputesParent(t *testing.T) {
	if err := Init(filepath.Join(t.TempDir(), "sms_delivery_report.db")); err != nil {
		t.Fatalf("Init: %v", err)
	}
	now := time.Now()
	if err := CreateSMSDelivery(
		SMSDelivery{MessageID: "msg-report", IMSI: "imsi-1", DeviceID: "dev-1", Peer: "+10086", Content: "hello", CreatedAt: now},
		[]SMSDeliveryPart{
			{PartNo: 1, CallID: "call-1", RPMR: 1, SentAt: now},
			{PartNo: 2, CallID: "call-2", RPMR: 2, SentAt: now},
		},
	); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySMSDeliveryPartReport(SMSDeliveryPartReport{
		MessageID: "msg-report", PartNo: 1, RPMR: 1, State: SMSDeliveryPartStateAcked, SIPCode: 202, At: now.Add(time.Second),
	}); err != nil {
		t.Fatalf("ApplySMSDeliveryPartReport part 1: %v", err)
	}
	status, err := GetSMSDeliveryStatus("msg-report")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != SMSDeliveryStatePartialAck || status.Acks != 1 || status.Parts[0].State != SMSDeliveryPartStateAcked || status.Parts[1].State != SMSDeliveryPartStatePending {
		t.Fatalf("partial status=%+v parts=%+v", status, status.Parts)
	}
	if _, err := ApplySMSDeliveryPartReport(SMSDeliveryPartReport{
		MessageID: "msg-report", PartNo: 2, RPMR: 2, State: SMSDeliveryPartStateAcked, SIPCode: 202, At: now.Add(2 * time.Second),
	}); err != nil {
		t.Fatalf("ApplySMSDeliveryPartReport part 2: %v", err)
	}
	status, err = GetSMSDeliveryStatus("msg-report")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != SMSDeliveryStateAcked || status.Acks != 2 {
		t.Fatalf("acked status=%+v", status)
	}
}

func TestApplySMSDeliveryPartReportRollsBackPartWhenParentUpdateFails(t *testing.T) {
	if err := Init(filepath.Join(t.TempDir(), "sms_delivery_report_rollback.db")); err != nil {
		t.Fatalf("Init: %v", err)
	}
	now := time.Now()
	if err := CreateSMSDelivery(
		SMSDelivery{MessageID: "msg-report-rollback", IMSI: "imsi-1", DeviceID: "dev-1", Peer: "+10086", Content: "hello", CreatedAt: now},
		[]SMSDeliveryPart{{PartNo: 1, CallID: "call-1", RPMR: 1, SentAt: now}},
	); err != nil {
		t.Fatal(err)
	}
	if err := DB.Exec(`
CREATE TRIGGER fail_sms_delivery_parent_update
BEFORE UPDATE ON sms_delivery
WHEN OLD.message_id = 'msg-report-rollback'
BEGIN
	SELECT RAISE(ABORT, 'injected parent update failure');
END`).Error; err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	if _, err := ApplySMSDeliveryPartReport(SMSDeliveryPartReport{
		MessageID: "msg-report-rollback", PartNo: 1, RPMR: 1, State: SMSDeliveryPartStateAcked, SIPCode: 202, At: now.Add(time.Second),
	}); err == nil {
		t.Fatal("ApplySMSDeliveryPartReport succeeded despite injected parent failure")
	}
	status, err := GetSMSDeliveryStatus("msg-report-rollback")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != SMSDeliveryStatePending || status.Acks != 0 || len(status.Parts) != 1 || status.Parts[0].State != SMSDeliveryPartStatePending {
		t.Fatalf("rollback status=%+v parts=%+v", status, status.Parts)
	}
}

func TestUnknownSMSDeliveryCanConvergeFromLateReport(t *testing.T) {
	if err := Init(filepath.Join(t.TempDir(), "sms_delivery_unknown.db")); err != nil {
		t.Fatalf("Init: %v", err)
	}
	now := time.Now()
	if err := CreateSMSDelivery(
		SMSDelivery{MessageID: "msg-unknown", IMSI: "imsi-1", DeviceID: "dev-1", Peer: "+10086", Content: "hello", CreatedAt: now},
		[]SMSDeliveryPart{{PartNo: 1, CallID: "call-1", RPMR: 1, SentAt: now}},
	); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySMSDeliveryPartReport(SMSDeliveryPartReport{
		MessageID: "msg-unknown", PartNo: 1, RPMR: 1, State: SMSDeliveryPartStateUnknown, ErrorText: "transaction timeout", At: now.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	status, err := GetSMSDeliveryStatus("msg-unknown")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != SMSDeliveryStateUnknown || status.Acks != 0 || status.LastError != "transaction timeout" || status.Parts[0].State != SMSDeliveryPartStateUnknown {
		t.Fatalf("unknown status=%+v parts=%+v", status, status.Parts)
	}
	if _, err := ApplySMSDeliveryPartReport(SMSDeliveryPartReport{
		InReplyTo: "call-1", DeviceID: "dev-1", RPMR: 1, State: SMSDeliveryPartStateAcked, SIPCode: 200, At: now.Add(2 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	status, err = GetSMSDeliveryStatus("msg-unknown")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != SMSDeliveryStateAcked || status.Acks != 1 || status.LastError != "" || status.Parts[0].State != SMSDeliveryPartStateAcked {
		t.Fatalf("converged status=%+v parts=%+v", status, status.Parts)
	}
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
	duplicate := SMSDeliveryPart{MessageID: "msg-legacy", PartNo: 1, CallID: "duplicate-call", RPMR: 7, State: SMSDeliveryPartStatePending, SentAt: time.Now()}
	if err := DB.Create(&duplicate).Error; err == nil {
		t.Fatal("composite unique index accepted a duplicate part")
	}
}

func TestPartUniqueKeyMigrationRecomputesParentAfterDeduplication(t *testing.T) {
	if err := Init(filepath.Join(t.TempDir(), "legacy_parent_state.db")); err != nil {
		t.Fatalf("Init: %v", err)
	}
	now := time.Now()
	if err := CreateSMSDelivery(
		SMSDelivery{MessageID: "msg-dedupe", IMSI: "imsi-1", DeviceID: "dev-1", Peer: "+10086", Content: "hello", CreatedAt: now},
		[]SMSDeliveryPart{
			{PartNo: 1, CallID: "call-1", RPMR: 1, SentAt: now},
			{PartNo: 2, CallID: "call-2", RPMR: 2, SentAt: now},
		},
	); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySMSDeliveryPartReport(SMSDeliveryPartReport{
		MessageID: "msg-dedupe", PartNo: 1, RPMR: 1, State: SMSDeliveryPartStateAcked, At: now.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	if err := DB.Exec(`DROP INDEX ` + smsDeliveryPartUniqueIndex).Error; err != nil {
		t.Fatal(err)
	}
	duplicate := SMSDeliveryPart{
		MessageID: "msg-dedupe",
		PartNo:    2,
		CallID:    "call-2-new",
		RPMR:      2,
		State:     SMSDeliveryPartStateFailed,
		ErrorText: "deduplicated failure",
		SentAt:    now,
		CreatedAt: now.Add(2 * time.Second),
		UpdatedAt: now.Add(2 * time.Second),
	}
	if err := DB.Create(&duplicate).Error; err != nil {
		t.Fatal(err)
	}
	if err := DB.Model(&SMSDelivery{}).Where("message_id = ?", "msg-dedupe").Updates(map[string]any{
		"acks": 99, "state": SMSDeliveryStateAcked, "last_error": "stale",
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := MigrateSMSDeliveryPartUniqueKey(DB); err != nil {
		t.Fatalf("MigrateSMSDeliveryPartUniqueKey: %v", err)
	}
	status, err := GetSMSDeliveryStatus("msg-dedupe")
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Parts) != 2 || status.Parts[1].CallID != "call-2-new" {
		t.Fatalf("parts=%+v", status.Parts)
	}
	if status.State != SMSDeliveryStateFailed || status.Acks != 1 || status.LastError != "deduplicated failure" {
		t.Fatalf("delivery=%+v", status)
	}
	assertSMSDeliveryPartUniqueIndex(t, DB)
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
