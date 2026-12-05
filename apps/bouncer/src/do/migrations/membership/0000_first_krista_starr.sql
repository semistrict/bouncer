CREATE TABLE `membership` (
	`id` text PRIMARY KEY NOT NULL,
	`app_id` text NOT NULL,
	`email` text NOT NULL,
	`user_id` text,
	`status` text DEFAULT 'waitlisted' NOT NULL,
	`role` text DEFAULT 'member' NOT NULL,
	`note` text,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
