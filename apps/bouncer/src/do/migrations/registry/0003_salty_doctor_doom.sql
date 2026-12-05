ALTER TABLE `access_tokens` ADD `admin_hash` text;--> statement-breakpoint
ALTER TABLE `auth_codes` ADD `admin_hash` text;--> statement-breakpoint
ALTER TABLE `device_codes` ADD `admin_hash` text;--> statement-breakpoint
ALTER TABLE `device_codes` ADD `request_admin_hashes_json` text DEFAULT '[]' NOT NULL;