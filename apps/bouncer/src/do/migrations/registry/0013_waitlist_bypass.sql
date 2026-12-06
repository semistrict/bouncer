CREATE TABLE `waitlist_bypass` (
	`entry` text PRIMARY KEY NOT NULL,
	`note` text,
	`created_by` text NOT NULL,
	`created_at` integer NOT NULL
);
