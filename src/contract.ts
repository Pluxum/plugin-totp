import { z } from 'zod'

export const TotpStatus = z.object({
	enabled: z.boolean(),
	confirmedAt: z.string().nullable(),
	remainingRecoveryCodes: z.number().int(),
	canManage: z.boolean(),
})
export type TotpStatus = z.infer<typeof TotpStatus>

export const TotpBeginResult = z.object({
	secret: z.string(),
	otpauthUri: z.string(),
	issuer: z.string(),
	account: z.string(),
})
export type TotpBeginResult = z.infer<typeof TotpBeginResult>

export const TotpConfirmResult = z.object({
	recoveryCodes: z.array(z.string()),
})
export type TotpConfirmResult = z.infer<typeof TotpConfirmResult>
