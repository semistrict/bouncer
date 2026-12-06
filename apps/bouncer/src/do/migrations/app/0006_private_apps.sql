CREATE TABLE `private_document` (
	`id` integer PRIMARY KEY NOT NULL,
	`document_json` text NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
ALTER TABLE `app_config` ADD `client_id` text;