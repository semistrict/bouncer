CREATE TABLE `login_transfer_tokens` (
	`token_hash` text PRIMARY KEY NOT NULL,
	`transfer_id` text NOT NULL,
	`expires_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_login_transfer_tokens_transfer` ON `login_transfer_tokens` (`transfer_id`,`expires_at`);--> statement-breakpoint
CREATE INDEX `idx_login_transfer_tokens_expires` ON `login_transfer_tokens` (`expires_at`);--> statement-breakpoint
DROP INDEX `login_transfers_token_hash_unique`;--> statement-breakpoint
ALTER TABLE `login_transfers` ADD `claimed_token_hash` text;--> statement-breakpoint
CREATE UNIQUE INDEX `login_transfers_claimed_token_hash_unique` ON `login_transfers` (`claimed_token_hash`);--> statement-breakpoint
ALTER TABLE `login_transfers` DROP COLUMN `token_hash`;
