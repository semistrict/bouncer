ALTER TABLE `login_transfers` ADD `direction` text DEFAULT 'pull' NOT NULL;--> statement-breakpoint
ALTER TABLE `login_transfers` ADD `claimer_poll_token_hash` text;--> statement-breakpoint
ALTER TABLE `login_transfers` ADD `claimer_ip_hash` text;--> statement-breakpoint
ALTER TABLE `login_transfers` ADD `initiator_session_id` text;--> statement-breakpoint
ALTER TABLE `login_transfers` ADD `confirm_code` text;