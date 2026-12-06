CREATE TABLE `domain_orgs` (
	`domain` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`creator_user_id` text NOT NULL,
	`creator_email` text NOT NULL,
	`created_at` integer NOT NULL,
	`completed_at` integer
);
--> statement-breakpoint
CREATE UNIQUE INDEX `domain_orgs_org_id_unique` ON `domain_orgs` (`org_id`);