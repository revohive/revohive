package db

import (
	"path/filepath"
	"testing"
)

func TestInitCreatesCoreSchema(t *testing.T) {
	if err := Init(filepath.Join(t.TempDir(), "schema.db")); err != nil {
		t.Fatalf("Init() error = %v", err)
	}
	sqlDB, err := DB.DB()
	if err != nil {
		t.Fatalf("DB.DB() error = %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	models := []struct {
		name  string
		model any
	}{
		{name: "devices", model: &Device{}},
		{name: "SIM cards", model: &SIMCard{}},
		{name: "SIM subscriptions", model: &SIMSubscription{}},
		{name: "card policies", model: &CardPolicy{}},
		{name: "SMS history", model: &SMS{}},
		{name: "SMS contacts", model: &SMSContact{}},
		{name: "SMS deliveries", model: &SMSDelivery{}},
		{name: "SMS delivery parts", model: &SMSDeliveryPart{}},
	}
	for _, item := range models {
		if !DB.Migrator().HasTable(item.model) {
			t.Errorf("Init() did not create %s table", item.name)
		}
	}
	if !DB.Migrator().HasColumn(&Device{}, "iccid") {
		t.Error("devices table is missing canonical iccid column")
	}
	if !DB.Migrator().HasColumn(&SMSDelivery{}, "parts_total") {
		t.Error("SMS delivery table is missing parts_total column")
	}
}
