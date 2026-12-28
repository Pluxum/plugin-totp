# Two-Factor Auth (TOTP) for Pluxum

Official [Pluxum](https://github.com/Pluxum/pluxum) module (`@pluxum/plugin-totp`) adding RFC 6238 TOTP two-factor authentication and single-use recovery codes to email/password accounts.

## Features

- Pure Node `node:crypto` RFC 6238 TOTP implementation compatible with 1Password, Bitwarden, Google Authenticator, Apple Passwords, and any standard authenticator app.
- Per-user TOTP secrets stored encrypted in Pluxum's X25519 keyring (`this.ctx.secrets`), never in plaintext database columns.
- Verifies 2FA only **after** password verification succeeds (zero user-enumeration oracle), with rate limiting and strict time-step replay protection.
- Generates 8 hashed single-use recovery codes on activation.
- Dedicated `/totp` setup page, `/login` code input (`auth.login` slot), command palette entry, and staff recovery permission (`totp.manage`).

## Install

In Pluxum (Plugin API `^1.5.0`), open **Admin → Modules → Add module** and install `@pluxum/plugin-totp`.

## Develop

```sh
pnpm install
pnpm typecheck
pnpm test
pnpm build
```

## License

AGPL-3.0-only
