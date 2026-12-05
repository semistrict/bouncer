CREATE TABLE `org_config` (
	`id` text PRIMARY KEY NOT NULL,
	`app_id` text NOT NULL,
	`name` text NOT NULL,
	`slug` text NOT NULL,
	`domains_json` text DEFAULT '[]' NOT NULL,
	`auto_join_domains` integer DEFAULT 0 NOT NULL,
	`metadata_json` text DEFAULT '{}' NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `org_custom_roles` (
	`slug` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`description` text,
	`permissions_json` text DEFAULT '[]' NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `org_invitations` (
	`id` text PRIMARY KEY NOT NULL,
	`token_hash` text NOT NULL,
	`email` text NOT NULL,
	`role_slugs_json` text DEFAULT '["member"]' NOT NULL,
	`state` text DEFAULT 'pending' NOT NULL,
	`invited_by_user_id` text,
	`expires_at` integer NOT NULL,
	`created_at` integer NOT NULL,
	`accepted_at` integer
);
--> statement-breakpoint
CREATE UNIQUE INDEX `org_invitations_token_hash_unique` ON `org_invitations` (`token_hash`);--> statement-breakpoint
CREATE INDEX `idx_org_invitations_email` ON `org_invitations` (`email`);--> statement-breakpoint
CREATE INDEX `idx_org_invitations_state` ON `org_invitations` (`state`);--> statement-breakpoint
CREATE TABLE `org_member_refs` (
	`email` text PRIMARY KEY NOT NULL,
	`membership_key` text NOT NULL,
	`user_id` text,
	`added_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `org_member_refs_membership_key_unique` ON `org_member_refs` (`membership_key`);