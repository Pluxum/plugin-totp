import { resolve } from 'node:path'
import type { Principal } from '@pluxum/domain'
import { createTestRuntime, type TestRuntimeHarness } from '@pluxum/runtime/testing'
import { definePlugin, type AuthGuardContribution } from '@pluxum/sdk'
import type { ApiService, ForumService } from '@pluxum/sdk/forum'
import { Result } from 'better-result'
import { afterEach, beforeEach, expect, test } from 'vitest'

import type { TotpBeginResult, TotpConfirmResult, TotpStatus } from '../src/contract.ts'
import TotpPlugin from '../src/index.ts'
import { PERM_MANAGE } from '../src/shared.ts'
import { decodeBase32, totpCodeAt, totpStepFor } from '../src/totp.ts'

const alice: Principal = { userId: '00000000-0000-4000-8000-000000000001', roles: ['member'] }
const bob: Principal = { userId: '00000000-0000-4000-8000-000000000002', roles: ['member'] }
const admin: Principal = { userId: '00000000-0000-4000-8000-000000000009', roles: ['admin'] }

type Action = Parameters<ApiService['registerExtAction']>[0]
let actions: Map<string, Action>
let authGuard: AuthGuardContribution | undefined
let removeUser: (userId: string) => Promise<void>
let harness: TestRuntimeHarness

class FakeForum extends definePlugin({ id: 'fake-forum', provides: 'forum' }) {
	override setup(): ForumService {
		const used: Partial<ForumService> = {
			registerUiSlots: () => () => {},
			registerPermissions: () => () => {},
			registerPaletteCommands: () => () => {},
			registerAuthGuard: (guard) => {
				authGuard = guard
				return () => {
					authGuard = undefined
				}
			},
			registerUserRemoval: ({ remove }) => {
				removeUser = async (userId) => {
					await remove({ userId, ghostId: '00000000-0000-4000-8000-000000000099' })
				}
				return () => {}
			},
			site: () => ({
				name: 'Pluxum Test',
				tagline: '',
				description: '',
				defaultTheme: 'nord',
				defaultLocale: 'zh-CN',
				locales: ['zh-CN', 'en', 'pt-PT'],
				brand: { logo: null, icon: null, social: null },
			}),
			can: (principal, action) =>
				action === PERM_MANAGE ? principal.roles.includes('admin') : true,
			getUser: async (ref) => {
				if (ref === alice.userId || ref === 'alice') {
					return Result.ok({ id: alice.userId!, handle: 'alice', displayName: 'Alice' })
				}
				return Result.ok({ id: bob.userId!, handle: 'bob', displayName: 'Bob' })
			},
		}
		return used as ForumService
	}
}

class FakeApi extends definePlugin({ id: 'fake-api', provides: 'api' }) {
	override setup(): ApiService {
		const used: Partial<ApiService> = {
			registerExtAction: (action) => {
				actions.set(action.action, action as unknown as Action)
				return () => {}
			},
		}
		return used as ApiService
	}
}

async function parsed(schema: Action['input'], value: unknown): Promise<unknown> {
	const result = await schema['~standard'].validate(value)
	if (result.issues) throw new Error(result.issues[0]?.message ?? 'invalid')
	return result.value
}

async function call<T>(principal: Principal, name: string, input: unknown = {}) {
	const action = actions.get(name)
	if (!action) throw new Error(`No action "${name}"`)
	const result = await action.handle({
		principal,
		input: await parsed(action.input, input),
		signal: new AbortController().signal,
	})
	return result.isOk()
		? { value: (await parsed(action.output, result.value)) as T }
		: { code: result.error.code }
}

beforeEach(async () => {
	actions = new Map()
	authGuard = undefined
	harness = await createTestRuntime()
	harness.register(FakeForum)
	harness.register(FakeApi)
	harness.register(TotpPlugin, { migrations: resolve(import.meta.dirname, '../migrations') })
	await harness.runtime.startAll()
})

afterEach(() => harness.close())

test('enrolls TOTP, prevents code replay, accepts single-use recovery codes, and supports admin reset', async () => {
	// Before enrollment, login passes without a code
	expect(
		await authGuard?.verifyLogin?.({
			userId: alice.userId!,
			email: 'alice@example.com',
			clientAddress: null,
			fields: {},
		}),
	).toBeUndefined()

	const begin = await call<TotpBeginResult>(alice, 'begin')
	expect(begin.value?.otpauthUri).toContain('otpauth://totp/')
	const secret = begin.value!.secret
	const secretBytes = decodeBase32(secret)
	const currentStep = totpStepFor(Date.now())
	const currentCode = totpCodeAt(secretBytes, currentStep)

	// Confirming with wrong code fails
	expect(await call(alice, 'confirm', { code: '000000' })).toEqual({ code: 'invalid' })

	// Confirming with valid code enables TOTP and returns 8 recovery codes
	const confirmed = await call<TotpConfirmResult>(alice, 'confirm', { code: currentCode })
	expect(confirmed.value?.recoveryCodes).toHaveLength(8)

	const status = await call<TotpStatus>(alice, 'status')
	expect(status.value).toMatchObject({ enabled: true, remainingRecoveryCodes: 8 })

	// Login without code is rejected
	const missing = await authGuard?.verifyLogin?.({
		userId: alice.userId!,
		email: 'alice@example.com',
		clientAddress: null,
		fields: {},
	})
	expect(missing?.code).toBe('invalid')

	// Replaying the exact same step used during confirm is rejected!
	const replay = await authGuard?.verifyLogin?.({
		userId: alice.userId!,
		email: 'alice@example.com',
		clientAddress: null,
		fields: { code: currentCode },
	})
	expect(replay?.code).toBe('invalid')

	// Next step (+1 within window) succeeds!
	const nextCode = totpCodeAt(secretBytes, currentStep + 1)
	expect(
		await authGuard?.verifyLogin?.({
			userId: alice.userId!,
			email: 'alice@example.com',
			clientAddress: null,
			fields: { code: nextCode },
		}),
	).toBeUndefined()

	// Single-use recovery code works once and fails the second time
	const recovery = confirmed.value!.recoveryCodes[0]!
	expect(
		await authGuard?.verifyLogin?.({
			userId: alice.userId!,
			email: 'alice@example.com',
			clientAddress: null,
			fields: { code: recovery },
		}),
	).toBeUndefined()
	expect(
		(
			await authGuard?.verifyLogin?.({
				userId: alice.userId!,
				email: 'alice@example.com',
				clientAddress: null,
				fields: { code: recovery },
			})
		)?.code,
	).toBe('invalid')

	expect((await call<TotpStatus>(alice, 'status')).value?.remainingRecoveryCodes).toBe(7)

	// Non-admin cannot reset Alice; admin can
	expect(await call(bob, 'admin-reset', { target: 'alice' })).toEqual({ code: 'forbidden' })
	expect(await call(admin, 'admin-reset', { target: 'alice' })).toEqual({
		value: { userId: alice.userId!, reset: true },
	})
	expect((await call<TotpStatus>(alice, 'status')).value?.enabled).toBe(false)

	// Re-enroll and verify user removal clears enrollment
	const again = await call<TotpBeginResult>(alice, 'begin')
	const codeAgain = totpCodeAt(decodeBase32(again.value!.secret), totpStepFor(Date.now()))
	await call(alice, 'confirm', { code: codeAgain })
	await removeUser(alice.userId!)
	expect((await call<TotpStatus>(alice, 'status')).value?.enabled).toBe(false)
})
