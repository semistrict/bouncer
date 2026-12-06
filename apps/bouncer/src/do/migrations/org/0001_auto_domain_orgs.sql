CREATE TABLE `org_meta` (
	`key` text PRIMARY KEY NOT NULL,
	`value` text NOT NULL
);
--> statement-breakpoint
ALTER TABLE `org_config` ADD `auto_domain` text;