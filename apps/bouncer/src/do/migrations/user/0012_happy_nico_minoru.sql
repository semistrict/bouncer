ALTER TABLE `auth_codes` ADD `impersonation_id` text;--> statement-breakpoint
ALTER TABLE `refresh_tokens` ADD `impersonation_id` text;--> statement-breakpoint
ALTER TABLE `sessions` ADD `auth_method` text;