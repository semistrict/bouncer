DROP INDEX `idx_apps_origin_policy`;--> statement-breakpoint
ALTER TABLE `apps_index` ADD `client_id` text;--> statement-breakpoint
-- Every canonical app so far is a public app, whose client_id is its origin. Legacy per-policy
-- rows (policy_hash <> '') keep NULL and never become canonical.
UPDATE `apps_index` SET `client_id` = `origin` WHERE `policy_hash` = '';--> statement-breakpoint
CREATE UNIQUE INDEX `idx_apps_client_id` ON `apps_index` (`client_id`);--> statement-breakpoint
CREATE INDEX `idx_apps_origin` ON `apps_index` (`origin`);
