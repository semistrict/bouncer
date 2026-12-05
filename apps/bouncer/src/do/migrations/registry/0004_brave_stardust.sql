CREATE TABLE `app_configs` (
	`id` text PRIMARY KEY NOT NULL,
	`origin` text NOT NULL,
	`content_hash` text NOT NULL,
	`config_json` text NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `app_configs_content_hash_unique` ON `app_configs` (`content_hash`);--> statement-breakpoint
CREATE INDEX `idx_app_configs_origin` ON `app_configs` (`origin`);--> statement-breakpoint
ALTER TABLE `access_tokens` ADD `config_id` text;--> statement-breakpoint
ALTER TABLE `apps_index` ADD `active_config_id` text;--> statement-breakpoint
ALTER TABLE `auth_codes` ADD `config_id` text;--> statement-breakpoint
ALTER TABLE `device_codes` ADD `config_id` text;