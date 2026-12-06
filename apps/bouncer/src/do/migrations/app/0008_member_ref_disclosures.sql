ALTER TABLE `member_refs` ADD `membership_id` text;--> statement-breakpoint
ALTER TABLE `member_refs` ADD `membership_updated_at` integer;--> statement-breakpoint
ALTER TABLE `member_refs` ADD `status` text;--> statement-breakpoint
ALTER TABLE `member_refs` ADD `username` text;--> statement-breakpoint
ALTER TABLE `member_refs` ADD `synced` integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE `member_refs` ADD `shared_name` text;