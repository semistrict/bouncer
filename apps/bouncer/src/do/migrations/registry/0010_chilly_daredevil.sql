CREATE TABLE `encryption_keys` (
	`kid` text PRIMARY KEY NOT NULL,
	`seed` text NOT NULL,
	`public_key` text NOT NULL,
	`active` integer DEFAULT 1 NOT NULL,
	`created_at` integer NOT NULL
);
