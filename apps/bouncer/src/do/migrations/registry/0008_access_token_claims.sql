ALTER TABLE `access_tokens` ADD `claims_json` text;--> statement-breakpoint
CREATE INDEX `idx_access_tokens_expires` ON `access_tokens` (`expires_at`);