CREATE TABLE `spent_bot_nonces` (
	`nonce_hash` text PRIMARY KEY NOT NULL,
	`expires_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_spent_bot_nonces_expires` ON `spent_bot_nonces` (`expires_at`);--> statement-breakpoint
ALTER TABLE `login_transfers` ADD `created_ip_hash` text;--> statement-breakpoint
ALTER TABLE `magic_challenges` ADD `created_ip_hash` text;--> statement-breakpoint
CREATE INDEX `idx_magic_email_status` ON `magic_challenges` (`email`,`status`);