# Require 2FA for Mattermost

On Mattermost Team Edition people can turn on two-factor authentication, but the server cannot require it. The setting that does (`EnforceMultifactorAuthentication`) needs a paid license. This plugin does it without one.

It has two modes:

- **Remind** (default): everyone without 2FA gets a private message once a day with the steps to turn it on. Nobody is blocked.
- **Enforce**: people also have 24 hours to do it. After that they are logged out and cannot log in again until an administrator lets them in.

## Install

You need Mattermost 11.7 or later on Linux, x86-64 or arm64, with PostgreSQL.

1. Set `ServiceSettings.EnableMultifactorAuthentication` to `true`. While it is off, the plugin reminds and blocks nobody and writes an error to the server log.
2. Download the `.tar.gz` for your server from the [latest release](https://github.com/skynet2/mattermost-plugin-require-2fa/releases/latest): `linux-amd64` for x86-64, `linux-arm64` for arm64.
3. Open **System Console > Plugins > Plugin Management** and upload the file. If uploads are turned off, set `PluginSettings.EnableUploads` to `true` in `config.json` first.
4. Enable **Require 2FA**. It starts in Remind mode.

When most people have 2FA (`/2fa list` shows who does not), start enforcing:

1. Turn on 2FA for your own account.
2. Tell people the date. The login page does not explain a refusal, see [below](#what-a-blocked-person-sees).
3. Open **System Console > Plugins > Require 2FA** and set **Mode** to **Enforce**.

## Reminders

A bot called `@require-2fa` sends them. In Enforce mode the message also says how many hours are left. People who are already blocked get no message.

Each person gets at most one message in 24 hours. There are two exceptions, the command `/2fa remind` and the switch to Enforce. After the switch everyone who still has time gets a message with the deadline within 5 minutes, even if they were reminded the same day. If a message cannot be sent, the error is in the server log and the next try is a day later.

To send the message now, use `/2fa remind`. The next scheduled one then comes a day later. To avoid sending it twice, the command skips people who got one in the last 5 minutes. It works for up to 15 seconds. If that is not enough for everyone, the reply says so, and running it again goes on with the rest.

If a person already has the username `require-2fa`, the bot cannot be created and nobody is reminded. The error is in the server log. Blocking works without the bot.

## Who is blocked in Enforce mode

Everyone without 2FA whose time is over, administrators too. The time runs from the switch to Enforce, or from the creation of the account for newer accounts. Restarting the server or the plugin does not start it again. Switching back to Remind clears it, so the next switch to Enforce gives everyone the full time.

These are never reminded or blocked:

- bots
- people on the allowed list in the settings
- people who log in through GitLab, Google, SAML or another single sign-on service. Mattermost does not let them turn on its 2FA, so require it in that service.

Logins are checked at once. The plugin also looks for people to log out every 5 minutes, so someone who turns 2FA off is logged out within minutes. Personal access tokens and connected OAuth apps keep working.

## Commands

Only system administrators can use them, and only they see the replies.

| Command | What it does |
|---|---|
| `/2fa list` | shows who has no 2FA and when they are blocked |
| `/2fa remind` | sends the reminder now to everyone without 2FA who is not blocked yet |
| `/2fa remind @user...` | sends it only to these people |
| `/2fa grant @user...` | lets people in for 24 hours to set up 2FA, in Enforce mode |
| `/2fa help` | shows help |

## Settings

Open **System Console > Plugins > Require 2FA**.

| Setting | Default | Meaning |
|---|---|---|
| Mode | Remind | Remind or Enforce, see above |
| Hours to set up 2FA | 24 | for Enforce mode, 0 means no time at all |
| People who do not need 2FA | empty | usernames separated by commas or spaces, for service accounts |

If a new value is invalid, the plugin keeps the old settings and an error appears in the server log. Fix the value soon: if it is still invalid when the server restarts, the plugin does not start and nobody is reminded or checked.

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
