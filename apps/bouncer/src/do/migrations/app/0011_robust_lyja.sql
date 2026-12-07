CREATE TABLE `temporary_accounts` (
	`id` text PRIMARY KEY NOT NULL,
	`mode` text NOT NULL,
	`temp_user_id` text NOT NULL,
	`temp_email` text NOT NULL,
	`client_id` text NOT NULL,
	`org_id` text,
	`resource` text,
	`scope` text NOT NULL,
	`agent_name` text,
	`workspace_name` text,
	`claimed_workspace_name` text,
	`return_uri` text,
	`claim_token_hash` text NOT NULL,
	`state` text DEFAULT 'unclaimed' NOT NULL,
	`expires_at` integer NOT NULL,
	`created_at` integer NOT NULL,
	`claimed_at` integer,
	`claimed_by_user_id` text,
	`claimed_by_email` text,
	`agent_tokens_revoked` integer DEFAULT 0 NOT NULL,
	`family_id` text,
	`claim_finalized_at` integer,
	`cleaned_at` integer,
	`claim_index_pruned_at` integer
);
--> statement-breakpoint
CREATE UNIQUE INDEX `temporary_accounts_temp_user_id_unique` ON `temporary_accounts` (`temp_user_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `temporary_accounts_claim_token_hash_unique` ON `temporary_accounts` (`claim_token_hash`);--> statement-breakpoint
CREATE INDEX `idx_temporary_accounts_state_expires` ON `temporary_accounts` (`state`,`expires_at`);--> statement-breakpoint
CREATE INDEX `idx_temporary_accounts_claimed_prune` ON `temporary_accounts` (`state`,`claim_index_pruned_at`,`claimed_at`);--> statement-breakpoint
CREATE TABLE `user_subjects` (
	`user_id` text PRIMARY KEY NOT NULL,
	`seed_user_id` text NOT NULL,
	`created_at` integer NOT NULL
);
