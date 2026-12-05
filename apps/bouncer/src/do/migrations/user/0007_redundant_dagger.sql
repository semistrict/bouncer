ALTER TABLE `refresh_tokens` ADD `public_client` integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE `refresh_tokens` ADD `name_consent` integer DEFAULT 0 NOT NULL;