# rossh

Rotate SSH keys across all your servers from one desktop app, without locking yourself out.

macOS · Linux · Windows · MIT

## Features

- **Rotate.** rossh rotates a key on every host that trusts it. It adds the new key and checks that a fresh login with it works. Only then does it remove the old key. Your local key is replaced last, and the old one is archived in `~/.ssh/rossh-archive/`.
- **Audit.** See which keys can log in to which host, across every `authorized_keys` file. Remove unknown or stale keys, or revoke one key everywhere.
- **Grant access.** Add someone's public key to the hosts you choose. The key can be pasted, read from a `.pub` file or fetched by GitHub login. You can make access expire (`expiry-time`) or allow it only from certain addresses (`from=`).
- **Git hosting.** Works with GitHub (including Enterprise), GitLab (including self-managed) and Bitbucket Cloud. See which keys each account holds, replace a rotated key and remove old ones.
- **Cloud.** Works with Hetzner, DigitalOcean and AWS. Discover your VMs as hosts, and replace the key in the account's key list, which is used for new VMs.
- **Also:**
  - key health checks
  - a dry-run preview of every change
  - per-host notes
  - opening a host in your terminal
  - rollback for one host or a whole job
  - a CLI

## Safety

- An old key is never removed before a fresh login with its replacement succeeds.
- Each host's `authorized_keys` is backed up before it changes. Rollback touches only the lines rossh changed.
- Host keys are always verified. An unknown host needs your confirmation, and a changed host key stops everything.
- Each job is saved to disk before the first change, so an interrupted rotation can be resumed.
- Tokens are stored only in the OS secret store: Keychain on macOS, Credential Manager on Windows, Secret Service on Linux. rossh never reads `~/.aws` or other local cloud configs.
- rossh connects only to your hosts over SSH, and over HTTPS only to the accounts you add.

**Known limitation.** One case cannot be undone. A host accepts the new key, rossh starts removing the old one, and while that write is still in flight the host starts rejecting the new key. rossh reports this as unconfirmed, not as done.

## Hosts

Hosts come from three sources:

- `~/.ssh/config`, including `Include` and `ProxyJump`; wildcard entries are skipped
- hosts you add in the app
- your cloud accounts

rossh changes `~/.ssh/config` in one case only. If a rotation changes the key type and the default file name is taken, rossh adds an `IdentityFile` line and backs up the file first.

Not supported: hosts that use `ProxyCommand`, a custom `AuthorizedKeysFile`, Windows servers as targets, and rotating hardware (`sk-*`) keys.

## Install

Download a build from [Releases](https://github.com/idsulik/rossh/releases).

- **macOS:** the app is not signed or notarized yet. On first launch macOS blocks it: open **System Settings → Privacy & Security** and click **Open Anyway**, or run `xattr -dr com.apple.quarantine /Applications/rossh.app`.
- **Windows:** the app is not code-signed yet. In the SmartScreen warning, choose **More info → Run anyway**.
- **Linux:** needs GTK 4 and WebKitGTK 6.

To build from source you need Go (the version in `go.mod`), Node.js 24 and the [Wails v3](https://v3.wails.io/) CLI:

```sh
go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0
make build   # writes bin/rossh
```

## Usage

To open the app, run `rossh`. To try it without touching anything, run `ROSSH_DEMO=1 rossh`: it shows made-up hosts and never touches the network or `~/.ssh`.

The same binary is a CLI:

```sh
rossh audit
rossh rotate --key ~/.ssh/id_ed25519 --dry-run
rossh rotate --key ~/.ssh/id_ed25519
rossh finish <job>
rossh grant --github <login> --hosts web-1,web-2 --expires 2027-01-31
rossh revoke --fingerprint SHA256:...
```

- The CLI asks before it changes anything. Use `--yes` in scripts.
- `rotate` also updates, in the same run, every Git hosting and cloud account whose key list holds the key. Pick them with `--accounts a,b`, or skip them with `--accounts none`.
- Unknown host keys are trusted only with `--accept-new-hosts`.
- Exit codes: `0` ok, `1` error, `2` partial, `3` declined.
- `rossh help` lists every command.
- On Windows, run CLI commands with `start /wait rossh ...` so the output appears before the prompt returns.

rossh keeps its jobs, settings and history in `<user config dir>/rossh`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
