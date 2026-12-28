import { failure, type Principal } from '@pluxum/domain'
import { definePlugin, type AuthGuardRejection, type AuthLoginVerifyContext } from '@pluxum/sdk'
import type {} from '@pluxum/sdk/forum'
import { Result } from 'better-result'
import { and, count, eq, lt } from 'drizzle-orm'
import { z } from 'zod'

import { TotpBeginResult, TotpConfirmResult, TotpStatus } from './contract.ts'
import { tables, totpDevices, totpRecoveryCodes } from './database.ts'
import { EXT_ID, PERM_MANAGE, RECOVERY_CODE_COUNT } from './shared.ts'
import {
	buildOtpAuthUri,
	generateRecoveryCodes,
	generateTotpSecret,
	hashRecoveryCode,
	verifyTotpCode,
} from './totp.ts'

const TOTP_VERIFY_LIMIT = 10
const TOTP_VERIFY_WINDOW_MS = 15 * 60_000

const secretKeyFor = (userId: string) => `totp:${userId}`
const pendingKeyFor = (userId: string) => `pending:${userId}`

const CodeInput = z.object({
	code: z.string().trim().min(1).max(32),
})

const AdminResetInput = z.object({
	target: z.string().trim().min(1).max(120),
})

export default class TotpPlugin extends definePlugin({
	id: 'totp',
	inject: ['forum', 'api'],
	database: tables,
	sudo: { disable: true },
}) {
	override setup(): void {
		this.forum.registerUiSlots({ id: EXT_ID, slots: ['auth.login'] })
		this.forum.registerPermissions({
			id: EXT_ID,
			label: '两步验证（TOTP）',
			labelI18n: { en: 'Two-factor auth (TOTP)', 'pt-PT': 'Autenticação de dois fatores (TOTP)' },
			nodes: [
				{
					node: PERM_MANAGE,
					label: '重置成员两步验证',
					labelI18n: {
						en: 'Reset member two-factor auth',
						'pt-PT': 'Repor autenticação de dois fatores de membros',
					},
					description: '为丢失验证器的成员解除两步验证绑定',
					descriptionI18n: {
						en: 'Disable TOTP for members who lost their authenticator device.',
						'pt-PT': 'Desativar TOTP para membros que perderam o dispositivo autenticador.',
					},
					default: 'admin',
				},
			],
		})

		this.forum.registerPaletteCommands({
			id: EXT_ID,
			commands: [
				{
					id: 'open',
					label: '两步验证（2FA）',
					labelI18n: { en: 'Two-factor authentication', 'pt-PT': 'Autenticação de dois fatores' },
					keywords: ['2fa', 'totp', 'mfa', 'security', '两步验证', '安全'],
					href: '/totp',
					signedIn: true,
				},
			],
		})

		this.forum.registerAuthGuard({
			id: EXT_ID,
			verifyLogin: (context) => this.verifyLogin(context),
		})

		this.forum.registerUserRemoval({
			id: `${EXT_ID}.removal`,
			remove: async ({ userId }) => {
				await this.clearUserTotp(userId)
			},
		})

		this.api.registerExtAction({
			extId: EXT_ID,
			action: 'status',
			method: 'GET',
			login: true,
			input: z.object({}),
			output: TotpStatus,
			handle: ({ principal }) => this.status(principal),
		})

		this.api.registerExtAction({
			extId: EXT_ID,
			action: 'begin',
			method: 'POST',
			login: true,
			rate: { limit: 10, windowSeconds: 3600, bucket: 'actions' },
			input: z.object({}),
			output: TotpBeginResult,
			handle: ({ principal }) => this.begin(principal),
		})

		this.api.registerExtAction({
			extId: EXT_ID,
			action: 'confirm',
			method: 'POST',
			login: true,
			rate: { limit: 20, windowSeconds: 3600, bucket: 'actions' },
			input: CodeInput,
			output: TotpConfirmResult,
			handle: ({ principal, input }) => this.confirm(principal, input.code),
		})

		this.api.registerExtAction({
			extId: EXT_ID,
			action: 'disable',
			method: 'POST',
			login: true,
			rate: { limit: 10, windowSeconds: 3600, bucket: 'actions' },
			input: CodeInput,
			output: z.object({ disabled: z.literal(true) }),
			handle: ({ principal, input }) => this.disable(principal, input.code),
		})

		this.api.registerExtAction({
			extId: EXT_ID,
			action: 'admin-reset',
			method: 'POST',
			login: true,
			rate: { limit: 20, windowSeconds: 3600, bucket: 'actions' },
			input: AdminResetInput,
			output: z.object({ userId: z.string(), reset: z.boolean() }),
			handle: ({ principal, input }) => this.adminReset(principal, input.target),
		})
	}

	private async verifyLogin(
		context: AuthLoginVerifyContext,
	): Promise<AuthGuardRejection | undefined> {
		const [device] = await this.ctx.db
			.select()
			.from(totpDevices)
			.where(eq(totpDevices.userId, context.userId))
		if (!device?.enabled) return undefined

		const rate = await this.ctx.rates.consume(
			`login:${context.userId}`,
			TOTP_VERIFY_LIMIT,
			TOTP_VERIFY_WINDOW_MS,
		)
		if (!rate.allowed) {
			return {
				code: 'rate_limited',
				message: '两步验证尝试过于频繁，请稍后再试 / Too many 2FA attempts; please try again later.',
			}
		}

		const code = context.fields.code?.trim() ?? ''
		if (code === '') {
			return {
				code: 'invalid',
				message:
					'该账号已开启两步验证，请输入 6 位动态验证码或恢复码 / Two-factor authentication is enabled; enter your 6-digit code or a recovery code.',
			}
		}

		const ok = await this.verifyUserFactor(context.userId, device.lastStep, code)
		if (ok) return undefined
		return {
			code: 'invalid',
			message: '两步验证码或恢复码无效 / Invalid two-factor code or recovery code.',
		}
	}

	private async verifyUserFactor(
		userId: string,
		lastStep: number,
		rawCode: string,
	): Promise<boolean> {
		const secret = await this.ctx.secrets.get(secretKeyFor(userId))
		if (secret) {
			const matchedStep = verifyTotpCode(secret, rawCode, Date.now(), lastStep)
			if (matchedStep !== null) {
				const [updated] = await this.ctx.db
					.update(totpDevices)
					.set({ lastStep: matchedStep })
					.where(and(eq(totpDevices.userId, userId), lt(totpDevices.lastStep, matchedStep)))
					.returning({ userId: totpDevices.userId })
				if (updated) return true
			}
		}

		const hash = hashRecoveryCode(userId, rawCode)
		const [consumed] = await this.ctx.db
			.delete(totpRecoveryCodes)
			.where(and(eq(totpRecoveryCodes.userId, userId), eq(totpRecoveryCodes.codeHash, hash)))
			.returning({ id: totpRecoveryCodes.id })
		return consumed !== undefined
	}

	private async status(principal: Principal) {
		const { userId } = principal
		if (userId === null) return Result.err(failure('unauthenticated', 'auth.required'))
		const [[device], [codes]] = await Promise.all([
			this.ctx.db.select().from(totpDevices).where(eq(totpDevices.userId, userId)),
			this.ctx.db
				.select({ total: count() })
				.from(totpRecoveryCodes)
				.where(eq(totpRecoveryCodes.userId, userId)),
		])
		return Result.ok({
			enabled: device?.enabled === true,
			confirmedAt: device?.confirmedAt ? device.confirmedAt.toISOString() : null,
			remainingRecoveryCodes: device?.enabled ? (codes?.total ?? 0) : 0,
			canManage: this.forum.can(principal, PERM_MANAGE),
		})
	}

	private async begin(principal: Principal) {
		const { userId } = principal
		if (userId === null) return Result.err(failure('unauthenticated', 'auth.required'))
		const [existing] = await this.ctx.db
			.select({ enabled: totpDevices.enabled })
			.from(totpDevices)
			.where(eq(totpDevices.userId, userId))
		if (existing?.enabled) {
			return Result.err({
				code: 'conflict' as const,
				message: '两步验证已开启，请先停用后再重新绑定 / Two-factor authentication is already enabled.',
			})
		}

		const user = await this.forum.getUser(userId, principal)
		const account = user.isOk() ? user.value.handle : userId
		const issuer = this.forum.site().name || 'Pluxum'
		const secret = generateTotpSecret()
		await this.ctx.secrets.set(pendingKeyFor(userId), secret)
		return Result.ok({
			secret,
			otpauthUri: buildOtpAuthUri(issuer, account, secret),
			issuer,
			account,
		})
	}

	private async confirm(principal: Principal, code: string) {
		const { userId } = principal
		if (userId === null) return Result.err(failure('unauthenticated', 'auth.required'))
		const pending = await this.ctx.secrets.get(pendingKeyFor(userId))
		if (!pending) {
			return Result.err({
				code: 'invalid' as const,
				message: '请先开始绑定流程 / Start setup first before confirming a code.',
			})
		}

		const matchedStep = verifyTotpCode(pending, code, Date.now(), -1)
		if (matchedStep === null) {
			return Result.err({
				code: 'invalid' as const,
				message: '6 位动态验证码不正确，请核对手机时间后重试 / Invalid 6-digit code; check device clock and try again.',
			})
		}

		const recoveryCodes = generateRecoveryCodes(RECOVERY_CODE_COUNT)
		await this.ctx.secrets.set(secretKeyFor(userId), pending)
		await this.ctx.secrets.delete(pendingKeyFor(userId))
		const now = new Date()
		await this.ctx.db.transaction(async (tx) => {
			await tx
				.insert(totpDevices)
				.values({ userId, enabled: true, lastStep: matchedStep, confirmedAt: now })
				.onConflictDoUpdate({
					target: totpDevices.userId,
					set: { enabled: true, lastStep: matchedStep, confirmedAt: now },
				})
			await tx.delete(totpRecoveryCodes).where(eq(totpRecoveryCodes.userId, userId))
			await tx.insert(totpRecoveryCodes).values(
				recoveryCodes.map((raw) => ({
					userId,
					codeHash: hashRecoveryCode(userId, raw),
				})),
			)
		})
		return Result.ok({ recoveryCodes })
	}

	private async disable(principal: Principal, code: string) {
		const { userId } = principal
		if (userId === null) return Result.err(failure('unauthenticated', 'auth.required'))
		const [device] = await this.ctx.db
			.select()
			.from(totpDevices)
			.where(eq(totpDevices.userId, userId))
		if (!device?.enabled) {
			return Result.err(failure('not_found', 'route.not_found'))
		}
		const ok = await this.verifyUserFactor(userId, device.lastStep, code)
		if (!ok) {
			return Result.err({
				code: 'invalid' as const,
				message: '两步验证码或恢复码无效 / Invalid two-factor code or recovery code.',
			})
		}
		await this.clearUserTotp(userId)
		return Result.ok({ disabled: true as const })
	}

	private async adminReset(principal: Principal, target: string) {
		if (principal.userId === null) return Result.err(failure('unauthenticated', 'auth.required'))
		if (!this.forum.can(principal, PERM_MANAGE)) {
			return Result.err(failure('forbidden', 'permission.denied'))
		}
		const found = await this.forum.getUser(target, principal)
		if (found.isErr()) return found
		const targetUserId = found.value.id
		const [device] = await this.ctx.db
			.select({ enabled: totpDevices.enabled })
			.from(totpDevices)
			.where(eq(totpDevices.userId, targetUserId))
		await this.clearUserTotp(targetUserId)
		return Result.ok({ userId: targetUserId, reset: device?.enabled === true })
	}

	private async clearUserTotp(userId: string): Promise<void> {
		await Promise.all([
			this.ctx.secrets.delete(secretKeyFor(userId)),
			this.ctx.secrets.delete(pendingKeyFor(userId)),
			this.ctx.db.delete(totpDevices).where(eq(totpDevices.userId, userId)),
		])
	}
}
