# Klavidor Server on Proxmox VE

A [community-scripts](https://community-scripts.org) style installer: it creates an LXC container
and installs Klavidor Server in it, on Debian 13 or Alpine, amd64 or arm64.

```
deploy/proxmox/
  ct/kemlock-server.sh               runs on the Proxmox host: makes the container, and updates it
  install/kemlock-server-install.sh  runs inside the container: installs the server
  json/kemlock-server.json           the website's metadata for the script
  kemlock-lxc.sh                     the older standalone helper (Debian 12, flags), kept as it was
```

## Run it

As root in the Proxmox VE host's shell:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Arsslensoft/Klavidor-Server/main/deploy/proxmox/ct/kemlock-server.sh)"
```

It asks for Default or Advanced settings and for Debian or Alpine, then builds the container. The
defaults are small, since the server is one binary:

| OS | CPU | RAM | Disk |
|---|---|---|---|
| Debian 13 | 1 | 1024 MB | 4 GB |
| Alpine 3.24 | 1 | 512 MB | 2 GB |

The container is unprivileged. Every `var_*` setting of community-scripts works, for example
`var_cpu=2 var_ram=2048 bash -c "$(curl ...)"`, and so does `var_os=alpine` to skip the OS menu.

The script sets `COMMUNITY_SCRIPTS_URL` to this directory when it is unset, so the engine fetches
`install/kemlock-server-install.sh` from this repository and not from community-scripts/ProxmoxVE.
The engine itself (`build.func` and the rest) comes from community-scripts/core. `build.func` runs
as root on the Proxmox host, so `ct/kemlock-server.sh` can pin it: with `_cs_core_commit` and
`_cs_core_sha256` both set, it downloads `build.func` from that commit and checks the SHA-256
before it sources it, and stops if the file cannot be fetched or differs. To move the pin, pick a
commit, read its `core/build.func`, and put the commit and `sha256sum build.func` in the script.
With both values empty, the script warns (again below the screen clear) that `build.func` is not
pinned, and uses the `main` branch of community-scripts/core only after `KEMLOCK_ALLOW_UNPINNED=1`
or a yes at its prompt. `COMMUNITY_SCRIPTS_CORE_DIR` points the script at a local checkout (once
pinned, only when it is set explicitly).

## What it installs

- The release binary, not a build from source. The install script picks the archive for the
  machine (`uname -m`): `kemlock-<version>-x86_64-unknown-linux-musl.tar.gz` or
  `kemlock-<version>-aarch64-unknown-linux-musl.tar.gz`, downloads it with `SHA256SUMS` from the
  latest GitHub release, and stops if the SHA-256 does not match. Both are the assets
  `.github/workflows/release.yml` publishes.
- `kemlock-server` and `kemlock-cli` in `/opt/kemlock-server/bin`, run by the system user
  `kemlock`. The data (SQLite file, `server.key`) is in `/opt/kemlock-server/data`.
- `/opt/kemlock-server/.env`, with the setting names `KEMLOCK_DOMAIN`, `KEMLOCK_DATA_FOLDER`,
  `KEMLOCK_ADDRESS` (`127.0.0.1`), `KEMLOCK_PORT` (`8080`), `KEMLOCK_IP_HEADER` and
  `KEMLOCK_TRUSTED_PROXIES`. The other settings are in `docs/self-hosting.md`.
- A hardened systemd unit (`kemlock-server.service`) on Debian, an OpenRC service on Alpine.
- Caddy from the distribution's packages, as the HTTPS front on port **8443**.

The script checks the archive's SHA-256 against `SHA256SUMS` and its cosign signature against the
release workflow's identity (the repository was `Arsslensoft/Kemlock-Server` up to 0.4.1 and is
`Arsslensoft/Klavidor-Server` after it, and the script picks by version); a bad or missing
signature stops the install or update. cosign is in
no Debian 13 package, so the script downloads a pinned cosign release from Sigstore (checked
against that release's checksum file) into `/usr/local/lib/kemlock`. A container installed before
this check keeps the helper it was installed with, which checks only the SHA-256, until it is
recreated. You can also check the signature by hand with the `cosign verify-blob` line in
`docs/self-hosting.md` on the archive and its `.sigstore.json`.

An install, and every update run inside the container, need HTTPS (port 443) out to:

- `raw.githubusercontent.com`, for these scripts and the pinned `build.func`;
- `github.com` and `objects.githubusercontent.com`, for the release archive, `SHA256SUMS`, the
  signature bundle and cosign;
- `tuf-repo-cdn.sigstore.dev`, where cosign fetches Sigstore's trusted root to check the signature.
  Without it the update stops with "cosign could not fetch Sigstore's trusted root", before
  anything is touched.

## HTTPS

Klavidor Server speaks plain HTTP, and its first-run setup works only over HTTPS or from localhost.
It has no native TLS, so Caddy listens on `https://<container-ip>:8443`
with `tls internal` (a certificate from Caddy's own local CA) and proxies to `127.0.0.1:8080`. WebSocket upgrades pass through. The server listens
on loopback only. The browser warns once about the certificate; to trust it, import Caddy's root
certificate, `/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt`, on your devices.

The install script sets `KEMLOCK_DOMAIN=https://<container-ip>:8443`. Sign-in proofs are checked against
`KEMLOCK_DOMAIN`, so it has to be the address clients use.

### For production

Use a name and a certificate that clients trust:

1. Put a reverse proxy with a real certificate in front (Caddy, Traefik, nginx, Nginx Proxy
   Manager; the configs are in `deploy/proxy/`) and point it at `<container-ip>:8080`. For that,
   set `KEMLOCK_ADDRESS=0.0.0.0` in `.env`, and set `KEMLOCK_TRUSTED_PROXIES` to the proxy's address,
   or every client looks like the proxy.
2. Set `KEMLOCK_DOMAIN=https://vault.example.com` in `/opt/kemlock-server/.env`.
3. `systemctl restart kemlock-server` (Alpine: `rc-service kemlock-server restart`).

Or edit `/etc/caddy/Caddyfile` to your host name, and Caddy gets a Let's Encrypt certificate itself
if the container is reachable on ports 80 and 443. Then set `KEMLOCK_DOMAIN` to match and restart both
services. If the container's address changes (DHCP), do the same for the IP in `KEMLOCK_DOMAIN` and in the
Caddyfile, or reserve an address for it.

## The setup code

There is no admin token. On its first start the server logs a one-time setup code, and its setup
page asks for it before it creates the first admin account. The script prints the code when it
finishes. The code is valid until the server restarts: a restart before setup (after editing
`.env`, say) makes a new one, so read the latest in the container:

```bash
journalctl -u kemlock-server -o cat | grep -i 'setup code' | tail -n 1   # Debian
grep -i 'setup code' /var/log/kemlock-server.log | tail -n 1           # Alpine
```

## Update

Type `update` in the container's console. The update script checks the latest release against
`~/.kemlock-server`, downloads the release archive and `SHA256SUMS` with `kemlock-fetch-release`
(the helper the install script writes to `/usr/local/bin`, the same one the install uses), and checks
the SHA-256. Only then does it stop the service, replace the binaries, start the service and upgrade
Caddy. If the check fails, nothing is touched and the running version stays. The data is not
touched, and the server copies its SQLite file before a migration.

Since 0.3.0 the server reads only `KEMLOCK_*` names, so a container installed before then has a
`.env` with the old ones (`DOMAIN`, `ROCKET_PORT`, ...), and the server ignores them. The update
renames them in `/opt/kemlock-server/.env`, keeping each value as it is. It does this whenever you
type `update`, also when the container is already on the latest release (a container that was
updated to 0.3.0 or later before this existed is fixed that way; the service is then restarted, and
only if the file changed). `DOMAIN`, `ROCKET_ADDRESS`, `ROCKET_PORT`, `IP_HEADER`, `LOG_LEVEL` and
the `SSO_*` names are renamed every time, and so is `DATA_FOLDER=/opt/kemlock-server/data` (the
default now). The other names (`DATA_FOLDER` with another folder, `DATABASE_URL`, `SMTP_*`,
`SIGNUPS_*`, `PUSH_*` and the rest) are renamed only when the container was on a release before
0.3.0, because only then was the server still reading them; if it already ran 0.3.0 or later,
renaming them could point it at another database or override settings saved in the admin console,
so the update leaves them and prints a warning that names each one and its new name, for you to
rename or delete. Names that nothing replaces (`SSO_PKCE`, `PUSH_IDENTITY_URI`,
`PUSH_INSTALLATION_ID`, `PUSH_INSTALLATION_KEY`, `TRASH_AUTO_DELETE_DAYS`) are commented out, and
so is an old line whose new name is already set, in `.env`, in a systemd drop-in's `Environment=` or
in the TOML config file, so a fix you made there is not overridden. When the update changes the
file, it first copies it to `/opt/kemlock-server/.env.before-<version>`.

## Submitting it upstream

community-scripts takes new scripts in [DevScripts](https://github.com/community-scripts/DevScripts)
first (ProxmoxVE closes pull requests that add scripts), and then moves them to ProxmoxVE after
testing. Its website metadata is now kept on the website, so `json/kemlock-server.json` is the
text to give them, not a file their CI reads. To submit:

1. Delete the `COMMUNITY_SCRIPTS_URL` line, the `build.func` pin and their comments at the top of
   `ct/kemlock-server.sh`, and put back `source <(curl ... build.func)` as community-scripts writes it.
   Everything else is as community-scripts writes it.
2. Keep the files under `ct/`, `install/` and `json/` as they are, and open the pull request
   against DevScripts with its template.
3. The engine derives the install script's name from `APP`, lower-cased with spaces removed, which
   is why `APP` is still `Kemlock-Server`, the name before Klavidor, and the files are
   `kemlock-server*`: existing containers run `update` under that name. If the reviewers want a
   Klavidor name, the files are renamed with it and the old ones have to stay for those containers.

Test with the command at the top until then. The engine takes `dev_mode`, for example
`dev_mode=trace,keep bash -c "$(curl ...)"` keeps a container whose install failed.
