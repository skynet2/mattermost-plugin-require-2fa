# Require 2FA for Mattermost

On Mattermost Team Edition people can turn on two-factor authentication, but the server cannot require it. The setting that does (`EnforceMultifactorAuthentication`) needs a paid license. This plugin requires it without one.

People get 24 hours to set up 2FA. After that they are logged out and cannot log in again until an administrator lets them in.

## Install

You need Mattermost 11.7 or later on Linux, x86-64 or arm64, with PostgreSQL.

1. Set `ServiceSettings.EnableMultifactorAuthentication` to `true`. While it is off, the plugin blocks nobody and writes an error to the server log.
2. Turn on 2FA for your own account.
3. Tell people what is coming. The login page does not explain a refusal, see [below](#what-a-blocked-person-sees).
4. Download the `.tar.gz` for your server from the [latest release](https://github.com/skynet2/mattermost-plugin-require-2fa/releases/latest): `linux-amd64` for x86-64, `linux-arm64` for arm64.
5. Open **System Console > Plugins > Plugin Management** and upload the file. If uploads are turned off, set `PluginSettings.EnableUploads` to `true` in `config.json` first.
6. Enable **Require 2FA**.

## Who is blocked

Everyone without 2FA whose time is over, administrators too. For new accounts the time runs from the creation of the account. For older accounts it runs from the first time the plugin was enabled. Disabling and enabling the plugin does not start it again.

These are never blocked:

- bots
- people on the allowed list in the settings
- people who log in through GitLab, Google, SAML or another single sign-on service. Mattermost does not let them turn on its 2FA, so require it in that service.

Logins are checked at once. The plugin also looks for people to log out every 5 minutes, so someone who turns 2FA off is logged out within minutes. Personal access tokens and connected OAuth apps keep working.

## Commands

Only system administrators can use them, and only they see the replies.

| Command | What it does |
|---|---|
| `/2fa list` | shows who has no 2FA and when they are blocked |
| `/2fa grant @user...` | lets people in for 24 hours to set up 2FA |
| `/2fa help` | shows help |

## Settings

Open **System Console > Plugins > Require 2FA**.

| Setting | Default | Meaning |
|---|---|---|
| Hours to set up 2FA | 24 | 0 means no time at all |
| People who do not need 2FA | empty | usernames separated by commas or spaces, for service accounts |

If a new value is invalid, the plugin keeps the old settings and an error appears in the server log. Fix the value soon: if it is still invalid when the server restarts, the plugin does not start and nobody is checked.

## What a blocked person sees

Mattermost shows the same text as for a wrong password. The real reason is only in the server log. Explain it on the login page with `TeamSettings.CustomDescriptionText`, for example: "2FA is required. Can't log in? Ask an administrator."

## If every administrator is locked out

Run this on the server, then log in and set up 2FA:

```
mmctl --local plugin disable io.github.skynet2.require-2fa
```

It needs `ServiceSettings.EnableLocalMode` set to `true`.

## Limits

- If the plugin is not running, everyone can log in.
- If the plugin cannot read what it needs to decide, it lets the person in and writes an error to the server log.

## Development

```
make test
make lint
make dist
```

`make test-db` tests the database query. It needs an empty PostgreSQL database in `TEST_DATABASE_URL`.

`make dist` needs Go and `jq`. It writes one archive per architecture to `dist/`.

## License

[MIT](LICENSE)
