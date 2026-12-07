CREATE TABLE `temporary_claims` (
	`claim_token_hash` text PRIMARY KEY NOT NULL,
	`temp_account_id` text NOT NULL,
	`app_id` text NOT NULL,
	`expires_at` integer NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_temporary_claims_expires` ON `temporary_claims` (`expires_at`);--> statement-breakpoint
ALTER TABLE `access_tokens` ADD `temporary_account_id` text;