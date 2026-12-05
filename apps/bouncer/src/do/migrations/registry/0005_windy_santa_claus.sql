CREATE TABLE `oauth_clients` (
	`client_id` text PRIMARY KEY NOT NULL,
	`registration_type` text NOT NULL,
	`app_id` text,
	`org_id` text,
	`client_name` text NOT NULL,
	`client_type` text DEFAULT 'public' NOT NULL,
	`token_endpoint_auth_method` text DEFAULT 'none' NOT NULL,
	`client_secret_hash` text,
	`client_secret_prefix` text,
	`redirect_uris_json` text DEFAULT '[]' NOT NULL,
	`grant_types_json` text DEFAULT '["authorization_code","refresh_token"]' NOT NULL,
	`response_types_json` text DEFAULT '["code"]' NOT NULL,
	`scopes_json` text DEFAULT '[]' NOT NULL,
	`allowed_resources_json` text DEFAULT '[]' NOT NULL,
	`role` text DEFAULT 'member' NOT NULL,
	`roles_json` text DEFAULT '["member"]' NOT NULL,
	`permissions_json` text DEFAULT '[]' NOT NULL,
	`agent_name` text,
	`agent_kind` text,
	`metadata_json` text DEFAULT '{}' NOT NULL,
	`created_by_user_id` text,
	`revoked_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_oauth_clients_app` ON `oauth_clients` (`app_id`);--> statement-breakpoint
CREATE INDEX `idx_oauth_clients_org` ON `oauth_clients` (`org_id`);--> statement-breakpoint
CREATE INDEX `idx_oauth_clients_type` ON `oauth_clients` (`registration_type`);--> statement-breakpoint
ALTER TABLE `access_tokens` ADD `resource` text;--> statement-breakpoint
ALTER TABLE `auth_codes` ADD `resource` text;--> statement-breakpoint
ALTER TABLE `device_codes` ADD `resource` text;