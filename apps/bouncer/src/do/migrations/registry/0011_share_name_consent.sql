ALTER TABLE `access_tokens` ADD `share_name` integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE `auth_codes` ADD `share_name` integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE `device_codes` ADD `share_name` integer DEFAULT 0 NOT NULL;