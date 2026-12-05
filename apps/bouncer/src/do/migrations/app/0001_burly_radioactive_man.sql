CREATE TABLE `org_refs` (
	`org_id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`slug` text NOT NULL,
	`domains_json` text DEFAULT '[]' NOT NULL,
	`auto_join_domains` integer DEFAULT 0 NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
ALTER TABLE `app_config` ADD `policy_json` text DEFAULT '{}' NOT NULL;