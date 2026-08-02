package db

import (
	"time"

	"gorm.io/gorm"
)

const smsDeliveryPartUniqueIndex = "uk_sms_delivery_part_message_part"

// MigrateSMSDeliveryPartUniqueKey repairs the legacy non-unique part index so
// SQLite can use ON CONFLICT(message_id, part_no). The highest ID is the last
// inserted row for a duplicated part and is retained.
func MigrateSMSDeliveryPartUniqueKey(tx *gorm.DB) error {
	if tx == nil || !tx.Migrator().HasTable(&SMSDeliveryPart{}) {
		return nil
	}
	return tx.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`
DELETE FROM sms_delivery_part
WHERE id NOT IN (
	SELECT keep_id FROM (
		SELECT MAX(id) AS keep_id
		FROM sms_delivery_part
		GROUP BY message_id, part_no
	)
)`).Error; err != nil {
			return err
		}
		if err := tx.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS ` + smsDeliveryPartUniqueIndex + ` ON sms_delivery_part(message_id, part_no)`).Error; err != nil {
			return err
		}
		for _, legacy := range []string{"idx_sms_delivery_part_mid_no", "idx_sms_delivery_part_message_id"} {
			if err := tx.Exec(`DROP INDEX IF EXISTS ` + legacy).Error; err != nil {
				return err
			}
		}
		if tx.Migrator().HasTable(&SMSDelivery{}) &&
			tx.Migrator().HasColumn(&SMSDelivery{}, "parts_total") &&
			tx.Migrator().HasColumn(&SMSDeliveryPart{}, "state") {
			var messageIDs []string
			if err := tx.Model(&SMSDelivery{}).Pluck("message_id", &messageIDs).Error; err != nil {
				return err
			}
			now := time.Now()
			for _, messageID := range messageIDs {
				if err := recomputeSMSDelivery(tx, messageID, now); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
