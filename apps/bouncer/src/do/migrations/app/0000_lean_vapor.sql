CREATE TABLE `app_config` (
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
CREATE TABLE `member_refs` (
	`email` text PRIMARY KEY NOT NULL,
	`membership_key` text NOT NULL,
	`user_id` text,
	`added_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `member_refs_membership_key_unique` ON `member_refs` (`membership_key`);