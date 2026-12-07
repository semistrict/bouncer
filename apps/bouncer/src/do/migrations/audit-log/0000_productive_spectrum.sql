CREATE TABLE `audit_logs` (
	`id` text PRIMARY KEY NOT NULL,
	`app_id` text,
	`app_name` text,
	`app_origin` text,
	`action` text NOT NULL,
	`category` text NOT NULL,
	`actor_type` text NOT NULL,
	`actor_id` text,
	`actor_email` text,
	`actor_label` text,
	`target_type` text,
	`target_id` text,
	`target_label` text,
	`org_id` text,
	`ip_country` text,
	`user_agent` text,
	`metadata_json` text DEFAULT '{}' NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_audit_logs_created` ON `audit_logs` (`created_at`,`id`);--> statement-breakpoint
CREATE INDEX `idx_audit_logs_app_created` ON `audit_logs` (`app_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `idx_audit_logs_category_created` ON `audit_logs` (`category`,`created_at`);--> statement-breakpoint
CREATE INDEX `idx_audit_logs_action_created` ON `audit_logs` (`action`,`created_at`);--> statement-breakpoint
CREATE INDEX `idx_audit_logs_target_created` ON `audit_logs` (`target_type`,`target_id`,`created_at`);--> statement-breakpoint
CREATE TABLE `idempotent_events` (
	`id` text PRIMARY KEY NOT NULL,
	`created_at` integer NOT NULL,
	`month` text NOT NULL,
	`payload_json` text NOT NULL,
	`archived` integer DEFAULT 0 NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_idempotent_events_month` ON `idempotent_events` (`month`);--> statement-breakpoint
CREATE TABLE `pending_basin_events` (
	`id` text PRIMARY KEY NOT NULL,
	`payload_json` text NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `shard_meta` (
	`key` text PRIMARY KEY NOT NULL,
	`value` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `shard_months` (
	`month` text PRIMARY KEY NOT NULL,
	`state` text DEFAULT 'active' NOT NULL,
	`updated_at` integer NOT NULL
);
