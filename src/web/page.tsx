import { useLingui } from '@lingui/react'
import {
	defineWebPluginPage,
	useExtAction,
	useViewer,
	type WebPluginPageProps,
} from '@pluxum/sdk/web'
import {
	Button,
	FormError,
	Notice,
	PageHeader,
	Panel,
	Tag,
	TextInputField,
	Timestamp,
} from '@pluxum/ui'
import { Check, Copy, ShieldCheck } from 'lucide-react'
import { type FormEvent, useState } from 'react'

import type { TotpBeginResult, TotpConfirmResult, TotpStatus } from '../contract.ts'
import { EXT_ID } from '../shared.ts'

export const totpPage = defineWebPluginPage<TotpStatus>({
	path: '/totp',
	loader: async ({ api, i18n }) => {
		const status = api.orThrow(await api.call<TotpStatus>(`/ext/${EXT_ID}/status`))
		return {
			title: i18n._('totp.title'),
			description: i18n._('totp.about'),
			data: status,
		}
	},
	component: TotpPage,
})

function unwrapActionValue<T>(data: unknown): T | null {
	if (typeof data !== 'object' || data === null || !('value' in data)) return null
	return (data as { value: T }).value ?? null
}

function TotpPage({ data }: WebPluginPageProps<TotpStatus>) {
	const { _ } = useLingui()
	const viewer = useViewer()
	const beginAction = useExtAction(EXT_ID)
	const confirmAction = useExtAction(EXT_ID)
	const disableAction = useExtAction(EXT_ID)
	const resetAction = useExtAction(EXT_ID)

	const [code, setCode] = useState('')
	const [disableCode, setDisableCode] = useState('')
	const [resetTarget, setResetTarget] = useState('')
	const [copiedSecret, setCopiedSecret] = useState(false)
	const [copiedCodes, setCopiedCodes] = useState(false)

	if (!viewer?.user) {
		return (
			<>
				<PageHeader title={_('totp.title')} description={_('totp.about')} />
				<Notice>{_('totp.login')}</Notice>
			</>
		)
	}

	const pending = unwrapActionValue<TotpBeginResult>(beginAction.data)
	const confirmed = unwrapActionValue<TotpConfirmResult>(confirmAction.data)
	const resetResult = unwrapActionValue<{ userId: string; reset: boolean }>(resetAction.data)

	const copyText = async (text: string, setFlag: (next: boolean) => void) => {
		try {
			await navigator.clipboard.writeText(text)
			setFlag(true)
			setTimeout(() => setFlag(false), 1800)
		} catch {
			// Clipboard unavailable
		}
	}

	const onConfirm = (event: FormEvent<HTMLFormElement>) => {
		event.preventDefault()
		if (confirmAction.busy || code.trim() === '') return
		confirmAction.submit('confirm', { code: code.trim() })
	}

	const onDisable = (event: FormEvent<HTMLFormElement>) => {
		event.preventDefault()
		if (disableAction.busy || disableCode.trim() === '') return
		disableAction.submit('disable', { code: disableCode.trim() })
	}

	const onAdminReset = (event: FormEvent<HTMLFormElement>) => {
		event.preventDefault()
		if (resetAction.busy || resetTarget.trim() === '') return
		resetAction.submit('admin-reset', { target: resetTarget.trim() })
	}

	return (
		<div className="totp-page">
			<PageHeader title={_('totp.title')} description={_('totp.about')} />

			<Panel className="totp-card">
				<div className="totp-status-row">
					<span className="totp-heading">
						<ShieldCheck aria-hidden size={16} />
						{_('totp.status_label')}
					</span>
					<Tag tone={data.enabled ? 'success' : 'neutral'}>
						{data.enabled ? _('totp.enabled') : _('totp.disabled')}
					</Tag>
				</div>
				{data.enabled && (
					<p className="totp-meta">
						{data.confirmedAt && (
							<>
								{_('totp.confirmed_at')} <Timestamp iso={data.confirmedAt} />
								{' · '}
							</>
						)}
						{_('totp.recovery_left')}: {data.remainingRecoveryCodes}
					</p>
				)}
			</Panel>

			{confirmed?.recoveryCodes && confirmed.recoveryCodes.length > 0 && (
				<Panel className="totp-card">
					<Notice tone="warning">{_('totp.recovery_warning')}</Notice>
					<pre className="totp-codes">{confirmed.recoveryCodes.join('\n')}</pre>
					<Button
						type="button"
						tone="secondary"
						onPress={() => void copyText(confirmed.recoveryCodes.join('\n'), setCopiedCodes)}
					>
						{copiedCodes ? <Check aria-hidden size={14} /> : <Copy aria-hidden size={14} />}
						{copiedCodes ? _('totp.copied') : _('totp.copy_codes')}
					</Button>
				</Panel>
			)}

			{!data.enabled && !pending && (
				<Panel className="totp-card">
					<p className="totp-meta">{_('totp.setup_intro')}</p>
					<FormError message={beginAction.error} />
					<Button
						type="button"
						tone="primary"
						isPending={beginAction.busy}
						isDisabled={beginAction.busy}
						onPress={() => beginAction.submit('begin', {})}
					>
						{_('totp.begin')}
					</Button>
				</Panel>
			)}

			{!data.enabled && pending && (
				<Panel className="totp-card-wrap">
					<form onSubmit={onConfirm} className="totp-card">
						<p className="totp-meta">{_('totp.secret_hint')}</p>
						<div className="totp-secret-box">
							<code className="totp-secret">{pending.secret}</code>
							<Button
								type="button"
								size="sm"
								tone="secondary"
								onPress={() => void copyText(pending.secret, setCopiedSecret)}
							>
								{copiedSecret ? _('totp.copied') : _('totp.copy_secret')}
							</Button>
						</div>
						<p className="totp-uri">{pending.otpauthUri}</p>
						<TextInputField
							name="code"
							label={_('totp.confirm_field')}
							autoComplete="one-time-code"
							onValueChange={setCode}
							required
							maxLength={12}
						/>
						<FormError message={confirmAction.error} />
						<Button
							type="submit"
							tone="primary"
							isPending={confirmAction.busy}
							isDisabled={confirmAction.busy}
						>
							{_('totp.confirm')}
						</Button>
					</form>
				</Panel>
			)}

			{data.enabled && (
				<Panel className="totp-card-wrap">
					<form onSubmit={onDisable} className="totp-card">
						<h2 className="totp-heading">{_('totp.disable_heading')}</h2>
						<TextInputField
							name="disableCode"
							label={_('totp.disable_field')}
							autoComplete="one-time-code"
							onValueChange={setDisableCode}
							required
							maxLength={32}
						/>
						<FormError message={disableAction.error} />
						<Button
							type="submit"
							tone="danger"
							isPending={disableAction.busy}
							isDisabled={disableAction.busy}
						>
							{_('totp.disable')}
						</Button>
					</form>
				</Panel>
			)}

			{data.canManage && (
				<Panel className="totp-card-wrap">
					<form onSubmit={onAdminReset} className="totp-card">
						<h2 className="totp-heading">{_('totp.admin_reset_heading')}</h2>
						<p className="totp-meta">{_('totp.admin_reset_hint')}</p>
						<TextInputField
							name="target"
							label={_('totp.admin_reset_field')}
							onValueChange={setResetTarget}
							required
							maxLength={120}
						/>
						<FormError message={resetAction.error} />
						{resetResult && (
							<Notice tone={resetResult.reset ? 'success' : 'info'}>
								{resetResult.reset ? _('totp.admin_reset_done') : _('totp.admin_reset_noop')}
							</Notice>
						)}
						<Button
							type="submit"
							tone="secondary"
							isPending={resetAction.busy}
							isDisabled={resetAction.busy}
						>
							{_('totp.admin_reset_submit')}
						</Button>
					</form>
				</Panel>
			)}
		</div>
	)
}
