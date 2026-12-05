ALTER TABLE `refresh_tokens` ADD `rotated_at` integer;--> statement-breakpoint
ALTER TABLE `refresh_tokens` ADD `family_id` text;--> statement-breakpoint
CREATE INDEX `idx_user_refresh_family` ON `refresh_tokens` (`family_id`);