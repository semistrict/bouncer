CREATE TABLE `org_signup_rules` (
	`id` text PRIMARY KEY NOT NULL,
	`app_id` text NOT NULL,
	`domain` text NOT NULL,
	`org_id` text NOT NULL,
	`role` text NOT NULL,
	`enabled` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `idx_signup_rule_target` ON `org_signup_rules` (`app_id`,`domain`,`org_id`);