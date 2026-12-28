import { defineWebPlugins } from '@pluxum/sdk/web'

import { EXT_ID } from './shared.ts'
import { TotpLoginSlot } from './web/login-slot.tsx'
import { totpPage } from './web/page.tsx'

export const webPlugins = defineWebPlugins({
	[EXT_ID]: {
		slots: { 'auth.login': TotpLoginSlot },
		pages: [totpPage],
	},
})
