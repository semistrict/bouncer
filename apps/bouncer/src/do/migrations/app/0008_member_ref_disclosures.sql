ALTER TABLE `member_refs` ADD `username` text;--> statement-breakpoint
ALTER TABLE `member_refs` ADD `username_synced` integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE `member_refs` ADD `shared_name` text;