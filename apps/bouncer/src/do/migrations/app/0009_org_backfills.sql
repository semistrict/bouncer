CREATE TABLE `org_backfills` (
	`org_id` text PRIMARY KEY NOT NULL,
	`generation` integer NOT NULL,
	`after_email` text,
	`run_after` integer NOT NULL,
	`failures` integer DEFAULT 0 NOT NULL,
	`requested_at` integer NOT NULL
);
--> statement-breakpoint
ALTER TABLE `member_refs` ADD `email_domain` text;--> statement-breakpoint
CREATE INDEX `idx_member_refs_email_domain` ON `member_refs` (`email_domain`,`email`);--> statement-breakpoint
-- Valid emails have exactly one "@" (lib/email-address.ts emailDomain).
UPDATE `member_refs` SET `email_domain` = substr(`email`, instr(`email`, '@') + 1) WHERE instr(`email`, '@') > 0;--> statement-breakpoint
-- Every org that auto-joins today is backfilled once (docs/auto-join-backfill-design.md).
INSERT INTO `org_backfills` (`org_id`, `generation`, `after_email`, `run_after`, `failures`, `requested_at`)
SELECT `org_id`, 1, NULL, strftime('%s', 'now') * 1000, 0, strftime('%s', 'now') * 1000 FROM `org_refs` WHERE `auto_join_domains` = 1;
