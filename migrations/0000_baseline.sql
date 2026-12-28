CREATE SCHEMA IF NOT EXISTS "plugin_totp";
--> statement-breakpoint
CREATE TABLE "plugin_totp"."totp_devices" (
	"user_id" text PRIMARY KEY NOT NULL,
	"enabled" boolean DEFAULT false NOT NULL,
	"last_step" bigint DEFAULT -1 NOT NULL,
	"confirmed_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "plugin_totp"."totp_recovery_codes" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" text NOT NULL REFERENCES "plugin_totp"."totp_devices"("user_id") ON DELETE CASCADE,
	"code_hash" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "totp_recovery_user_hash_idx" ON "plugin_totp"."totp_recovery_codes" ("user_id", "code_hash");
--> statement-breakpoint
CREATE INDEX "totp_recovery_user_idx" ON "plugin_totp"."totp_recovery_codes" ("user_id");
