ALTER TABLE `membership` ADD `org_id` text;--> statement-breakpoint
ALTER TABLE `membership` ADD `roles_json` text DEFAULT '[]' NOT NULL;--> statement-breakpoint
ALTER TABLE `membership` ADD `custom_attributes_json` text DEFAULT '{}' NOT NULL;