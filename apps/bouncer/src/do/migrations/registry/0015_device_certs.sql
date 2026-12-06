ALTER TABLE `device_codes` ADD `device_name` text;--> statement-breakpoint
ALTER TABLE `device_codes` ADD `device_keys` text;--> statement-breakpoint
ALTER TABLE `device_codes` ADD `device_proof_jti` text;--> statement-breakpoint
CREATE UNIQUE INDEX `device_codes_device_proof_jti_unique` ON `device_codes` (`device_proof_jti`);