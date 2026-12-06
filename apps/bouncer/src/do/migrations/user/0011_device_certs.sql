CREATE TABLE `refresh_devices` (
	`family_id` text PRIMARY KEY NOT NULL,
	`device_id` text NOT NULL,
	`client_id` text NOT NULL,
	`app_id` text NOT NULL,
	`device_name` text,
	`device_keys` text NOT NULL,
	`created_at` integer NOT NULL,
	`last_refreshed_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_user_refresh_devices_device` ON `refresh_devices` (`app_id`,`device_id`);--> statement-breakpoint
CREATE TABLE `device_removals` (
	`app_id` text NOT NULL,
	`device_id` text NOT NULL,
	`removed_at` integer NOT NULL,
	PRIMARY KEY(`app_id`, `device_id`)
);
