CREATE TABLE `invitation_index` (
	`token_hash` text PRIMARY KEY NOT NULL,
	`invitation_id` text NOT NULL,
	`org_id` text NOT NULL,
	`app_id` text NOT NULL,
	`email` text NOT NULL,
	`expires_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `invitation_index_invitation_id_unique` ON `invitation_index` (`invitation_id`);--> statement-breakpoint
CREATE INDEX `idx_invitation_index_org` ON `invitation_index` (`org_id`);--> statement-breakpoint
CREATE TABLE `org_index` (
	`org_id` text PRIMARY KEY NOT NULL,
	`app_id` text NOT NULL,
	`name` text NOT NULL,
	`slug` text NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_org_index_app` ON `org_index` (`app_id`);--> statement-breakpoint
CREATE TABLE `pending_org_memberships` (
	`email` text NOT NULL,
	`org_id` text NOT NULL,
	`app_id` text NOT NULL,
	`membership_key` text NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `idx_pending_org_email_org` ON `pending_org_memberships` (`email`,`org_id`);--> statement-breakpoint
CREATE INDEX `idx_pending_org_email` ON `pending_org_memberships` (`email`);--> statement-breakpoint
ALTER TABLE `access_tokens` ADD `org_id` text;--> statement-breakpoint
ALTER TABLE `apps_index` ADD `policy_json` text DEFAULT '{}' NOT NULL;--> statement-breakpoint
ALTER TABLE `auth_codes` ADD `org_id` text;--> statement-breakpoint
ALTER TABLE `device_codes` ADD `org_id` text;