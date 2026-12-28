import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const RECOVERY_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'
const STEP_SECONDS = 30
const DIGITS = 6

export function encodeBase32(bytes: Uint8Array): string {
	let bits = 0
	let value = 0
	let output = ''
	for (const byte of bytes) {
		value = (value << 8) | byte
		bits += 8
		while (bits >= 5) {
			bits -= 5
			output += BASE32_ALPHABET[(value >>> bits) & 31]
		}
	}
	if (bits > 0) {
		output += BASE32_ALPHABET[(value << (5 - bits)) & 31]
	}
	return output
}

export function decodeBase32(input: string): Uint8Array {
	const cleaned = input.toUpperCase().replaceAll(/[\s=-]+/g, '')
	let bits = 0
	let value = 0
	const out: number[] = []
	for (const char of cleaned) {
		const idx = BASE32_ALPHABET.indexOf(char)
		if (idx < 0) throw new TypeError(`Invalid base32 character: ${char}`)
		value = (value << 5) | idx
		bits += 5
		if (bits >= 8) {
			bits -= 8
			out.push((value >>> bits) & 0xff)
		}
	}
	return new Uint8Array(out)
}

export function generateTotpSecret(): string {
	return encodeBase32(randomBytes(20))
}

export function totpStepFor(nowMs: number): number {
	return Math.floor(nowMs / 1000 / STEP_SECONDS)
}

export function totpCodeAt(secretBytes: Uint8Array, step: number): string {
	const counter = Buffer.alloc(8)
	counter.writeBigUInt64BE(BigInt(step), 0)
	const hmac = createHmac('sha1', secretBytes).update(counter).digest()
	const offset = (hmac[hmac.length - 1] ?? 0) & 0x0f
	const binary =
		(((hmac[offset] ?? 0) & 0x7f) << 24) |
		(((hmac[offset + 1] ?? 0) & 0xff) << 16) |
		(((hmac[offset + 2] ?? 0) & 0xff) << 8) |
		((hmac[offset + 3] ?? 0) & 0xff)
	const mod = 10 ** DIGITS
	return String(binary % mod).padStart(DIGITS, '0')
}

/**
 * Verifies a 6-digit RFC 6238 TOTP code within `±window` 30-second steps, rejecting any step at or
 * before `lastUsedStep` to prevent replay within the validity window. Returns the matched step or null.
 */
export function verifyTotpCode(
	secretBase32: string,
	rawCode: string,
	nowMs = Date.now(),
	lastUsedStep = -1,
	window = 1,
): number | null {
	const normalized = rawCode.replaceAll(/[\s-]+/g, '')
	if (!/^\d{6}$/.test(normalized)) return null
	const secretBytes = decodeBase32(secretBase32)
	const current = totpStepFor(nowMs)
	const supplied = Buffer.from(normalized, 'utf8')
	for (let delta = -window; delta <= window; delta += 1) {
		const step = current + delta
		if (step < 0 || step <= lastUsedStep) continue
		const expected = Buffer.from(totpCodeAt(secretBytes, step), 'utf8')
		if (expected.length === supplied.length && timingSafeEqual(expected, supplied)) {
			return step
		}
	}
	return null
}

export function buildOtpAuthUri(issuer: string, accountLabel: string, secret: string): string {
	const cleanIssuer = issuer.replaceAll(':', '').trim() || 'Pluxum'
	const cleanAccount = accountLabel.replaceAll(':', '').trim() || 'member'
	const label = encodeURIComponent(`${cleanIssuer}:${cleanAccount}`)
	const params = new URLSearchParams({
		secret,
		issuer: cleanIssuer,
		algorithm: 'SHA1',
		digits: String(DIGITS),
		period: String(STEP_SECONDS),
	})
	return `otpauth://totp/${label}?${params.toString()}`
}

export function generateRecoveryCodes(count: number): string[] {
	const codes: string[] = []
	for (let i = 0; i < count; i += 1) {
		const bytes = randomBytes(10)
		let raw = ''
		for (const byte of bytes) {
			raw += RECOVERY_ALPHABET[byte % RECOVERY_ALPHABET.length]
		}
		codes.push(`${raw.slice(0, 5)}-${raw.slice(5, 10)}`)
	}
	return codes
}

export function normalizeRecoveryCode(raw: string): string {
	return raw.trim().toUpperCase().replaceAll(/[\s-]+/g, '')
}

export function hashRecoveryCode(userId: string, rawCode: string): string {
	return createHash('sha256')
		.update(`pluxum-totp-recovery\0${userId}\0${normalizeRecoveryCode(rawCode)}`)
		.digest('hex')
}
