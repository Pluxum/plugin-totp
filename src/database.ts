import { pluginSchema } from '@pluxum/sdk'
import { bigint, boolean, index, text, timestamp, uniqueIndex, uuid } from 'drizzle-orm/pg-core'

export const schema = pluginSchema('totp')

export const totpDevices = schema.table('totp_devices', {
	userId: text('user_id').primaryKey(),
	enabled: boolean('enabled').default(false).notNull(),
	lastStep: bigint('last_step', { mode: 'number' }).default(-1).notNull(),
	confirmedAt: timestamp('confirmed_at', { withTimezone: true }),
	createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
})

export const totpRecoveryCodes = schema.table(
	'totp_recovery_codes',
	{
		id: uuid('id').defaultRandom().primaryKey(),
		userId: text('user_id')
			.notNull()
			.references(() => totpDevices.userId, { onDelete: 'cascade' }),
		codeHash: text('code_hash').notNull(),
		createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
	},
	(table) => [
		uniqueIndex('totp_recovery_user_hash_idx').on(table.userId, table.codeHash),
		index('totp_recovery_user_idx').on(table.userId),
	],
)

export const tables = { totpDevices, totpRecoveryCodes }
