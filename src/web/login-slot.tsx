import { useLingui } from '@lingui/react'
import type { AuthSlotProps } from '@pluxum/sdk/web'
import { TextInputField } from '@pluxum/ui'

import { EXT_ID } from '../shared.ts'

export function TotpLoginSlot(_props: AuthSlotProps) {
	const { _ } = useLingui()
	return (
		<TextInputField
			name={`ext.${EXT_ID}.code`}
			label={_('totp.login_field')}
			hint={_('totp.login_hint')}
			autoComplete="one-time-code"
			maxLength={32}
		/>
	)
}
