CREATE TABLE `access_tokens` (
	`token_hash` text PRIMARY KEY NOT NULL,
	`client_id` text NOT NULL,
	`app_id` text NOT NULL,
	`policy_hash` text DEFAULT '' NOT NULL,
	`user_id` text NOT NULL,
	`scope` text NOT NULL,
	`expires_at` integer NOT NULL,
	`revoked_at` integer,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_access_tokens_user` ON `access_tokens` (`user_id`);--> statement-breakpoint
CREATE TABLE `apps_index` (
	`id` text PRIMARY KEY NOT NULL,
	`origin` text NOT NULL,
	`policy_hash` text DEFAULT '' NOT NULL,
	`admin_hashes` text DEFAULT '[]' NOT NULL,
	`name` text NOT NULL,
	`access_mode` text DEFAULT 'open' NOT NULL,
	`allow_remember_me` integer DEFAULT 1 NOT NULL,
	`owner_user_id` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `idx_apps_origin_policy` ON `apps_index` (`origin`,`policy_hash`);--> statement-breakpoint
CREATE TABLE `auth_codes` (
	`code_hash` text PRIMARY KEY NOT NULL,
	`client_id` text NOT NULL,
	`app_id` text NOT NULL,
	`policy_hash` text DEFAULT '' NOT NULL,
	`user_id` text NOT NULL,
	`redirect_uri` text NOT NULL,
	`scope` text NOT NULL,
	`nonce` text,
	`code_challenge` text,
	`code_challenge_method` text,
	`auth_time` integer NOT NULL,
	`remember_me` integer DEFAULT 0 NOT NULL,
	`expires_at` integer NOT NULL,
	`consumed_at` integer
);
--> statement-breakpoint
CREATE INDEX `idx_auth_codes_expires` ON `auth_codes` (`expires_at`);--> statement-breakpoint
CREATE TABLE `dev_outbox` (
	`id` text PRIMARY KEY NOT NULL,
	`to_email` text NOT NULL,
	`from_email` text NOT NULL,
	`subject` text NOT NULL,
	`text_body` text NOT NULL,
	`html_body` text NOT NULL,
	`meta_json` text,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_dev_outbox_to` ON `dev_outbox` (`to_email`,`created_at`);--> statement-breakpoint
CREATE TABLE `device_codes` (
	`device_code_hash` text PRIMARY KEY NOT NULL,
	`user_code` text NOT NULL,
	`client_id` text NOT NULL,
	`app_id` text NOT NULL,
	`policy_hash` text DEFAULT '' NOT NULL,
	`scope` text NOT NULL,
	`status` text DEFAULT 'pending' NOT NULL,
	`user_id` text,
	`auth_time` integer,
	`expires_at` integer NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `device_codes_user_code_unique` ON `device_codes` (`user_code`);--> statement-breakpoint
CREATE INDEX `idx_device_codes_expires` ON `device_codes` (`expires_at`);--> statement-breakpoint
CREATE TABLE `magic_challenges` (
	`id` text PRIMARY KEY NOT NULL,
	`email` text NOT NULL,
	`token_hash` text NOT NULL,
	`code_hash` text NOT NULL,
	`poll_token_hash` text NOT NULL,
	`remember_me` integer DEFAULT 0 NOT NULL,
	`return_to` text,
	`status` text DEFAULT 'pending' NOT NULL,
	`verified_user_id` text,
	`attempts` integer DEFAULT 0 NOT NULL,
	`created_at` integer NOT NULL,
	`expires_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `magic_challenges_token_hash_unique` ON `magic_challenges` (`token_hash`);--> statement-breakpoint
CREATE INDEX `idx_magic_expires` ON `magic_challenges` (`expires_at`);--> statement-breakpoint
CREATE TABLE `pending_invites` (
	`email` text NOT NULL,
	`app_id` text NOT NULL,
	`membership_key` text NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `idx_pending_invites_email_app` ON `pending_invites` (`email`,`app_id`);--> statement-breakpoint
CREATE INDEX `idx_pending_invites_email` ON `pending_invites` (`email`);--> statement-breakpoint
CREATE TABLE `rate_limits` (
	`key` text PRIMARY KEY NOT NULL,
	`count` integer NOT NULL,
	`reset_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `refresh_token_index` (
	`token_hash` text PRIMARY KEY NOT NULL,
	`user_id` text NOT NULL,
	`client_id` text NOT NULL,
	`app_id` text NOT NULL,
	`expires_at` integer NOT NULL,
	`revoked_at` integer
);
--> statement-breakpoint
CREATE INDEX `idx_refresh_index_user` ON `refresh_token_index` (`user_id`);--> statement-breakpoint
CREATE TABLE `session_index` (
	`token_hash` text PRIMARY KEY NOT NULL,
	`session_id` text NOT NULL,
	`user_id` text NOT NULL,
	`user_email` text NOT NULL,
	`remember_me` integer DEFAULT 0 NOT NULL,
	`user_agent` text,
	`ip_country` text,
	`created_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	`revoked_at` integer
);
--> statement-breakpoint
CREATE UNIQUE INDEX `session_index_session_id_unique` ON `session_index` (`session_id`);--> statement-breakpoint
CREATE INDEX `idx_session_index_user` ON `session_index` (`user_id`);--> statement-breakpoint
CREATE INDEX `idx_session_index_active` ON `session_index` (`revoked_at`,`expires_at`);--> statement-breakpoint
CREATE TABLE `signing_keys` (
	`kid` text PRIMARY KEY NOT NULL,
	`algorithm` text DEFAULT 'ES256' NOT NULL,
	`public_jwk` text NOT NULL,
	`private_jwk` text NOT NULL,
	`pairwise_secret` text NOT NULL,
	`active` integer DEFAULT 1 NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `users_index` (
	`id` text PRIMARY KEY NOT NULL,
	`email` text NOT NULL,
	`name` text,
	`created_at` integer NOT NULL,
	`last_login_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `users_index_email_unique` ON `users_index` (`email`);