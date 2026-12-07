CREATE TABLE `impersonations` (
	`id` text PRIMARY KEY NOT NULL,
	`kind` text NOT NULL,
	`actor_user_id` text NOT NULL,
	`actor_email` text NOT NULL,
	`actor_session_id` text NOT NULL,
	`subject_user_id` text NOT NULL,
	`subject_email` text NOT NULL,
	`org_id` text,
	`started_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	`family_id` text,
	`ended_at` integer,
	`end_reason` text,
	`ended_by_user_id` text,
	`end_audited_at` integer
);
--> statement-breakpoint
CREATE INDEX `idx_impersonations_live` ON `impersonations` (`ended_at`,`expires_at`);--> statement-breakpoint
ALTER TABLE `subjects` ADD `signed_in_at` integer;--> statement-breakpoint
ALTER TABLE `subjects` ADD `name_consent` integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE `subjects` ADD `name_consent_at` integer;--> statement-breakpoint
ALTER TABLE `subjects` ADD `shared_given_name` text;--> statement-breakpoint
ALTER TABLE `subjects` ADD `shared_family_name` text;