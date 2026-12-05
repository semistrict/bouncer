CREATE TABLE `org_refs` (
	`org_id` text PRIMARY KEY NOT NULL,
	`app_id` text NOT NULL,
	`membership_key` text NOT NULL,
	`added_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `org_refs_membership_key_unique` ON `org_refs` (`membership_key`);--> statement-breakpoint
CREATE INDEX `idx_user_org_refs_app` ON `org_refs` (`app_id`);--> statement-breakpoint
ALTER TABLE `refresh_tokens` ADD `org_id` text;