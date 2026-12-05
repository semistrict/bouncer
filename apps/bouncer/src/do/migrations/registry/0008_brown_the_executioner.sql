DROP TABLE `app_configs`;--> statement-breakpoint
DROP TABLE `origin_verifications`;--> statement-breakpoint
DROP TABLE `pq_auth_nonces`;--> statement-breakpoint
PRAGMA foreign_keys=OFF;--> statement-breakpoint
CREATE TABLE `__new_signing_keys` (
	`kid` text PRIMARY KEY NOT NULL,
	`algorithm` text DEFAULT 'ML-DSA-65' NOT NULL,
	`public_jwk` text NOT NULL,
	`private_jwk` text NOT NULL,
	`pairwise_secret` text NOT NULL,
	`active` integer DEFAULT 1 NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
INSERT INTO `__new_signing_keys`("kid", "algorithm", "public_jwk", "private_jwk", "pairwise_secret", "active", "created_at") SELECT "kid", "algorithm", "public_jwk", "private_jwk", "pairwise_secret", "active", "created_at" FROM `signing_keys`;--> statement-breakpoint
DROP TABLE `signing_keys`;--> statement-breakpoint
ALTER TABLE `__new_signing_keys` RENAME TO `signing_keys`;--> statement-breakpoint
PRAGMA foreign_keys=ON;--> statement-breakpoint
ALTER TABLE `access_tokens` DROP COLUMN `policy_hash`;--> statement-breakpoint
ALTER TABLE `access_tokens` DROP COLUMN `config_id`;--> statement-breakpoint
ALTER TABLE `access_tokens` DROP COLUMN `admin_hash`;--> statement-breakpoint
ALTER TABLE `apps_index` DROP COLUMN `active_config_id`;--> statement-breakpoint
ALTER TABLE `apps_index` DROP COLUMN `admin_hashes`;--> statement-breakpoint
ALTER TABLE `apps_index` DROP COLUMN `policy_json`;--> statement-breakpoint
ALTER TABLE `apps_index` DROP COLUMN `access_mode`;--> statement-breakpoint
ALTER TABLE `auth_codes` DROP COLUMN `policy_hash`;--> statement-breakpoint
ALTER TABLE `auth_codes` DROP COLUMN `config_id`;--> statement-breakpoint
ALTER TABLE `auth_codes` DROP COLUMN `admin_hash`;--> statement-breakpoint
ALTER TABLE `device_codes` DROP COLUMN `policy_hash`;--> statement-breakpoint
ALTER TABLE `device_codes` DROP COLUMN `config_id`;--> statement-breakpoint
ALTER TABLE `device_codes` DROP COLUMN `admin_hash`;--> statement-breakpoint
ALTER TABLE `device_codes` DROP COLUMN `request_admin_hashes_json`;