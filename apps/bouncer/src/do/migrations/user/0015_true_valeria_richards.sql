CREATE TABLE `handoff_codes` (
	`code_hash` text PRIMARY KEY NOT NULL,
	`primary_client_id` text NOT NULL,
	`target_client_id` text NOT NULL,
	`target_app_id` text NOT NULL,
	`org_id` text,
	`scope` text NOT NULL,
	`auth_time` integer NOT NULL,
	`share_name` integer DEFAULT 0 NOT NULL,
	`expires_at` integer NOT NULL,
	`consumed_at` integer
);
--> statement-breakpoint
CREATE INDEX `idx_user_handoff_codes_expires` ON `handoff_codes` (`expires_at`);