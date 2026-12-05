CREATE TABLE `origin_verifications` (
	`origin` text PRIMARY KEY NOT NULL,
	`app_id` text NOT NULL,
	`verification_method` text NOT NULL,
	`source_url` text NOT NULL,
	`keys_json` text DEFAULT '[]' NOT NULL,
	`require_pq_app_auth` integer DEFAULT 0 NOT NULL,
	`verified_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_origin_verifications_app` ON `origin_verifications` (`app_id`);--> statement-breakpoint
CREATE TABLE `pq_auth_nonces` (
	`jti_hash` text PRIMARY KEY NOT NULL,
	`origin` text NOT NULL,
	`expires_at` integer NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_pq_nonces_expires` ON `pq_auth_nonces` (`expires_at`);--> statement-breakpoint
ALTER TABLE `access_tokens` ADD `grant_type` text;