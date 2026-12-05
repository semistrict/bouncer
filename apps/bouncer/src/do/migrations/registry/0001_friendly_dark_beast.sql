CREATE TABLE `login_transfers` (
	`id` text PRIMARY KEY NOT NULL,
	`token_hash` text NOT NULL,
	`poll_token_hash` text NOT NULL,
	`remember_me` integer DEFAULT 0 NOT NULL,
	`return_to` text,
	`app_name` text,
	`target_user_agent` text,
	`target_country` text,
	`status` text DEFAULT 'pending' NOT NULL,
	`approved_user_id` text,
	`approved_email` text,
	`created_at` integer NOT NULL,
	`expires_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `login_transfers_token_hash_unique` ON `login_transfers` (`token_hash`);--> statement-breakpoint
CREATE INDEX `idx_login_transfers_expires` ON `login_transfers` (`expires_at`);