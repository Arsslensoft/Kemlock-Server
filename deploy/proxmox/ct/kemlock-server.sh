#!/usr/bin/env bash
# Until this script lives in community-scripts/ProxmoxVE, take the install script from this
# repository. Dropped when submitting upstream (see deploy/proxmox/README.md).
export COMMUNITY_SCRIPTS_URL="${COMMUNITY_SCRIPTS_URL:-https://raw.githubusercontent.com/Arsslensoft/Klavidor-Server/main/deploy/proxmox}"
# build.func runs as root on the Proxmox host. Once both pin values below are set, it is fetched
# from that one commit of community-scripts/core and checked against its SHA-256, never from a
# moving branch, and the script stops if it cannot be fetched or does not match. A pin with only one
# value, or a malformed one, stops the script. While both are empty, the script takes build.func
# from community-scripts/core `main` as it did before, but only after KEMLOCK_ALLOW_UNPINNED=1 or a
# yes at a prompt, and it warns again below the screen clear. To pin: pick a commit of
# community-scripts/core, read its
# core/build.func, and set both values (`sha256sum build.func`). Dropped when submitting upstream,
# like the line above (see deploy/proxmox/README.md).
_cs_warn_unpinned() {
  echo "WARNING: kemlock-server: build.func is NOT pinned (_cs_core_commit and _cs_core_sha256 are not set in this script)." >&2
  echo "WARNING: it was taken from the community-scripts/core main branch and runs as root on this host." >&2
}
# community-scripts/core main as of 2026-11-27.
_cs_core_commit="187905c4e3226c695c750806824392504cbf82e0"
_cs_core_sha256="5c30801926bf1185c8f0f11a1e33fb081ea2156aee889dbf2a70065a9db81426"
if [[ -n "$_cs_core_commit" || -n "$_cs_core_sha256" ]] && [[ ! "$_cs_core_commit" =~ ^[0-9a-f]{40}$ || ! "$_cs_core_sha256" =~ ^[0-9a-f]{64}$ ]]; then
  # Half a pin, or a mistyped one, is an error, never a silent fall back to the unpinned branch.
  echo "kemlock-server: the build.func pin is malformed: _cs_core_commit must be 40 lowercase hex digits and _cs_core_sha256 64, and both must be set (or both left empty); stopping" >&2
  exit 1
elif [[ -n "$_cs_core_commit" ]]; then
  # Pinned: a local checkout is used only when COMMUNITY_SCRIPTS_CORE_DIR names it.
  _cs_boot="${COMMUNITY_SCRIPTS_CORE_DIR:+${COMMUNITY_SCRIPTS_CORE_DIR}/core/build.func}"
  if [[ -n "$_cs_boot" && -r "$_cs_boot" ]]; then
    source "$_cs_boot"
  else
    export COMMUNITY_SCRIPTS_CORE_URL="https://raw.githubusercontent.com/community-scripts/core/${_cs_core_commit}"
    _cs_tmp="$(mktemp)"
    if ! curl -fsSL -o "$_cs_tmp" "${COMMUNITY_SCRIPTS_CORE_URL}/core/build.func"; then
      rm -f "$_cs_tmp"
      echo "kemlock-server: could not download build.func at ${_cs_core_commit}" >&2
      exit 1
    fi
    # Compared by hand, not with `sha256sum -c --status`: an update runs this inside the
    # container, and BusyBox's sha256sum (Alpine) has no --status.
    if [[ "$(sha256sum "$_cs_tmp" | awk '{print $1}')" != "$_cs_core_sha256" ]]; then
      rm -f "$_cs_tmp"
      echo "kemlock-server: build.func at ${_cs_core_commit} does not match the pinned SHA-256; stopping" >&2
      exit 1
    fi
    source "$_cs_tmp"
    rm -f "$_cs_tmp"
  fi
else
  _cs_unpinned=1
  _cs_warn_unpinned
  # No pin: take build.func from the moving main branch only when the person running this says
  # so, once in the environment (KEMLOCK_ALLOW_UNPINNED=1) or at this prompt.
  if [[ "${KEMLOCK_ALLOW_UNPINNED:-}" != 1 ]]; then
    if [[ -t 0 ]]; then
      read -r -p "Run an unpinned build.func from community-scripts/core main as root? [y/N] " _cs_answer || _cs_answer=""
      [[ "$_cs_answer" == [yY] || "$_cs_answer" == [yY][eE][sS] ]] || {
        echo "kemlock-server: stopping; set the pin in this script or run with KEMLOCK_ALLOW_UNPINNED=1" >&2
        exit 1
      }
    else
      echo "kemlock-server: stopping; there is no terminal to ask on. Set the pin in this script or run with KEMLOCK_ALLOW_UNPINNED=1" >&2
      exit 1
    fi
  fi
  _cs_boot="${COMMUNITY_SCRIPTS_CORE_DIR:-$(dirname "${BASH_SOURCE[0]}")/../../core}/core/build.func"
  source "$_cs_boot" 2>/dev/null || source <(curl -fsSL "${COMMUNITY_SCRIPTS_CORE_URL:-https://raw.githubusercontent.com/community-scripts/core/main}/core/build.func")
fi
# Copyright (c) 2021-2026 community-scripts ORG
# Author: Arsslensoft
# License: MIT | https://github.com/community-scripts/ProxmoxVE/raw/main/LICENSE
# Source: https://github.com/Arsslensoft/Klavidor-Server

# The hyphen is deliberate: the engine derives the install script (install/kemlock-server-install.sh),
# the website slug and the `update` command's script name from APP, lower-cased with spaces removed.
# So APP keeps the old name: the files, and containers already installed, are kemlock-server.
APP="Kemlock-Server"
var_tags="${var_tags:-password-manager}"
var_arm64="${var_arm64:-yes}"
var_unprivileged="${var_unprivileged:-1}"
if [[ -z "${var_os:-}" ]] && command -v pveversion >/dev/null 2>&1; then
  var_os=$(msg_menu "Choose the container OS" \
    "debian" "Debian 13" \
    "alpine" "Alpine (smaller footprint)")
fi

if [[ "${var_os:-}" == "alpine" ]]; then
  var_cpu="${var_cpu:-1}"
  var_ram="${var_ram:-512}"
  var_disk="${var_disk:-2}"
  var_version="${var_version:-3.24}"
else
  var_cpu="${var_cpu:-1}"
  var_ram="${var_ram:-1024}"
  var_disk="${var_disk:-4}"
  var_version="${var_version:-13}"
fi

header_info "$APP"
# header_info clears the screen: say again, below it, that build.func is not pinned.
[[ "${_cs_unpinned:-}" != 1 ]] || _cs_warn_unpinned
variables
color
catch_errors

# Writes the current kemlock-fetch-release before an update uses it: a container installed by an
# older version of the install script has a helper that checks the SHA-256 only. The helper is
# cut out of the install script (the heredoc in write_fetch_helper) that this repository serves
# beside this script, the one a new install would run, so an update verifies like an install. Any
# failure stops the update before anything is touched.
kemlock_refresh_helper() {
  local src helper
  src="$(mktemp)"
  helper="$(mktemp)"
  if ! curl -fsSL -o "$src" "${COMMUNITY_SCRIPTS_URL}/install/kemlock-server-install.sh"; then
    rm -f "$src" "$helper"
    msg_error "Could not download the current release verifier; the running version is unchanged"
    exit 1
  fi
  awk '/^  cat <<.EOT. >\/usr\/local\/bin\/kemlock-fetch-release$/ {f=1; next} f && /^EOT$/ {exit} f' "$src" >"$helper"
  if [[ "$(head -n 1 "$helper")" != "#!/bin/sh" ]] || ! grep -q 'cosign' "$helper"; then
    rm -f "$src" "$helper"
    msg_error "The release verifier in the install script is not what was expected; the running version is unchanged"
    exit 1
  fi
  install -m 0755 "$helper" /usr/local/bin/kemlock-fetch-release
  rm -f "$src" "$helper"
}

# Downloads the latest release and checks its SHA-256 and cosign signature, with the
# helper the install script wrote (kemlock-fetch-release). Nothing is stopped or replaced until it
# passes; if it fails, the running version stays.
kemlock_stage_release() {
  kemlock_refresh_helper
  KEMLOCK_STAGE="$(mktemp -d)"
  msg_info "Downloading and verifying the release"
  if ! KEMLOCK_VERSION="$(/usr/local/bin/kemlock-fetch-release "$KEMLOCK_STAGE")"; then
    rm -rf "$KEMLOCK_STAGE"
    msg_error "The release could not be downloaded or did not verify (the reason is above); the running version is unchanged"
    exit 1
  fi
  msg_ok "Verified ${APP} ${KEMLOCK_VERSION} (SHA-256 and cosign signature checked)"
}

# With the service stopped: puts the verified binaries in place.
kemlock_swap_binaries() {
  install -m 0755 "$KEMLOCK_STAGE/kemlock-server" /opt/kemlock-server/bin/kemlock-server
  install -m 0755 "$KEMLOCK_STAGE/kemlock-cli" /opt/kemlock-server/bin/kemlock-cli
  rm -rf "$KEMLOCK_STAGE"
  # check_for_gh_release compares against this file.
  echo "$KEMLOCK_VERSION" >"$HOME/.kemlock-server"
}

# The settings the server reads under other names since 0.3.0 (it read the Vaultwarden names before).
# Mirrors `NO_LONGER_READ` in crates/kemlock-server/src/config.rs, same pairs in the same order; a
# test there reads this block and fails if the two drift apart. One `OLD=NEW` pair per line, with
# nothing after the `=` when no setting replaces it.
# kemlock-env-renames: begin
KEMLOCK_ENV_RENAMES=(
  "DOMAIN=KEMLOCK_DOMAIN"
  "DATABASE_URL=KEMLOCK_DATABASE_URL"
  "DATA_FOLDER=KEMLOCK_DATA_FOLDER"
  "ROCKET_ADDRESS=KEMLOCK_ADDRESS"
  "ROCKET_PORT=KEMLOCK_PORT"
  "LOG_LEVEL=KEMLOCK_LOG_LEVEL"
  "IP_HEADER=KEMLOCK_IP_HEADER"
  "SIGNUPS_ALLOWED=KEMLOCK_SIGNUPS_ALLOWED"
  "SIGNUPS_VERIFY=KEMLOCK_SIGNUPS_VERIFY"
  "SIGNUPS_DOMAINS_WHITELIST=KEMLOCK_SIGNUPS_DOMAINS_WHITELIST"
  "INVITATIONS_ALLOWED=KEMLOCK_INVITATIONS_ALLOWED"
  "SMTP_HOST=KEMLOCK_SMTP_HOST"
  "SMTP_PORT=KEMLOCK_SMTP_PORT"
  "SMTP_SECURITY=KEMLOCK_SMTP_SECURITY"
  "SMTP_USERNAME=KEMLOCK_SMTP_USERNAME"
  "SMTP_PASSWORD=KEMLOCK_SMTP_PASSWORD"
  "SMTP_FROM=KEMLOCK_SMTP_FROM"
  "SMTP_FROM_NAME=KEMLOCK_SMTP_FROM_NAME"
  "SMTP_TIMEOUT=KEMLOCK_SMTP_TIMEOUT"
  "SMTP_ACCEPT_INVALID_CERTS=KEMLOCK_SMTP_ACCEPT_INVALID_CERTS"
  "SMTP_ACCEPT_INVALID_HOSTNAMES=KEMLOCK_SMTP_ACCEPT_INVALID_HOSTNAMES"
  "SSO_ENABLED=KEMLOCK_SSO_ENABLED"
  "SSO_AUTHORITY=KEMLOCK_SSO_AUTHORITY"
  "SSO_CLIENT_ID=KEMLOCK_SSO_CLIENT_ID"
  "SSO_CLIENT_SECRET=KEMLOCK_SSO_CLIENT_SECRET"
  "SSO_SCOPES=KEMLOCK_SSO_SCOPES"
  "SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION=KEMLOCK_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION"
  "SSO_SIGNUPS_MATCH_EMAIL=KEMLOCK_SSO_SIGNUPS_MATCH_EMAIL"
  "SSO_PKCE="
  "_ENABLE_EMAIL_2FA=KEMLOCK_EMAIL_2FA"
  "EMAIL_TOKEN_SIZE=KEMLOCK_EMAIL_TOKEN_SIZE"
  "EMAIL_EXPIRATION_TIME=KEMLOCK_EMAIL_EXPIRATION_TIME"
  "EMAIL_ATTEMPTS_LIMIT=KEMLOCK_EMAIL_ATTEMPTS_LIMIT"
  "PUSH_ENABLED=KEMLOCK_PUSH_RELAY"
  "PUSH_RELAY_URI=KEMLOCK_PUSH_RELAY_URL"
  "PUSH_IDENTITY_URI="
  "PUSH_INSTALLATION_ID="
  "PUSH_INSTALLATION_KEY="
  "TRASH_AUTO_DELETE_DAYS="
)
# kemlock-env-renames: end

# The names that are renamed whatever the previous version was (see kemlock_migrate_env).
kemlock_env_always_renamed() {
  case "$1" in
    DOMAIN | ROCKET_ADDRESS | ROCKET_PORT | IP_HEADER | LOG_LEVEL | SSO_*) return 0 ;;
    *) return 1 ;;
  esac
}

# What the service reads for NAME in an env file ($1, name in $2): the last NAME=value line, with
# the blanks around the name and the value and one pair of matching quotes taken off, as systemd
# and the OpenRC script do. Prints nothing when it is not set. Always succeeds.
kemlock_env_get() {
  local line v="" dq='"' sq="'"
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" =~ ^[[:space:]]*"$2"[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      v="${BASH_REMATCH[1]}"
      v="${v%"${v##*[![:space:]]}"}"
      if [[ "$v" =~ ^${dq}(.*)${dq}$ || "$v" =~ ^${sq}(.*)${sq}$ ]]; then
        v="${BASH_REMATCH[1]}"
      fi
    fi
  done 2>/dev/null <"$1"
  printf '%s' "$v"
  return 0
}

# Succeeds when the server would take NAME ($2) from somewhere else than the line being migrated:
# a non-blank value in the env file ($1), in a systemd drop-in's Environment= (unit_env, read once
# by the caller; the env file overrides it, so a renamed line would undo an admin's fix there), or
# in the TOML config file at the path in toml_file for the keys it supports. Says which one in
# KEMLOCK_ENV_WHERE. Every lookup may find nothing (no systemd on Alpine, no file), and none of
# them fails the update.
kemlock_env_set_elsewhere() {
  local key="" re v
  KEMLOCK_ENV_WHERE=""
  v="$(kemlock_env_get "$1" "$2")"
  if [[ "$v" =~ [^[:space:]] ]]; then
    KEMLOCK_ENV_WHERE="file"
    return 0
  fi
  re="(^Environment=|[[:space:]\"])${2}=[^[:space:]\"]"
  if [[ -n "${unit_env:-}" && "$unit_env" =~ $re ]]; then
    KEMLOCK_ENV_WHERE="unit"
    return 0
  fi
  case "$2" in
    KEMLOCK_DOMAIN) key=domain ;;
    KEMLOCK_DATABASE_URL) key=database_url ;;
    KEMLOCK_DATA_FOLDER) key=data_folder ;;
    KEMLOCK_ADDRESS) key=address ;;
    KEMLOCK_PORT) key=port ;;
    KEMLOCK_LOG_LEVEL) key=log_level ;;
    KEMLOCK_IP_HEADER) key=ip_header ;;
  esac
  if [[ -n "$key" && -n "${toml_file:-}" ]] && grep -Eq "^[[:space:]]*${key}[[:space:]]*=" "$toml_file" 2>/dev/null; then
    KEMLOCK_ENV_WHERE="toml"
    return 0
  fi
  return 1
}

# Since 0.3.0 the server reads only KEMLOCK_* names, and only warns in its log about the old ones, so
# a container installed before then, whose .env has DOMAIN and ROCKET_PORT, runs on the defaults
# (http://localhost:8080 as its address, which makes every password sign-in fail) until someone
# renames them. This renames them in /opt/kemlock-server/.env, and the update runs it whether or
# not there is a newer release, so a container that is already past 0.3.0 and has been broken since
# is fixed too. $1 is the version that is installed ("0.2.1" or "v0.2.1"; empty or unreadable is
# unknown). It sets KEMLOCK_ENV_CHANGED to 1 when it changed the file, for the caller to restart the
# service. The caller runs it with the service still up, which has its environment already: the
# new file is read at the next start. Nothing in here may fail the update (build.func traps errors
# and stops), so every command that can fail is guarded, and a problem is reported and skipped.
#
# Always renamed: the address, port, proxy header, log level and single sign-on names. They cannot
# switch the database, and the single sign-on ones only fill an empty settings table.
# Renamed only when the previous version is known and older than 0.3.0: every other name. Then the
# server was still reading them, so the new name restores what it ran with. From 0.3.0 on it has
# run without them: renaming now could point it at another data folder or let an old SMTP or
# sign-up line override what the admin saved in the console, so those lines stay and the update
# says so, for the admin to decide. The exception is DATA_FOLDER=/opt/kemlock-server/data, what the
# early installers wrote: it is the default now, so renaming it changes nothing.
# Names that nothing replaces are commented out. A name whose new name is already set (in .env, in
# the service's Environment=, or in the TOML config file) is commented out too, so the file never
# carries both and never overrides a fix made elsewhere. Values are kept byte for byte, only the
# name changes; comments, other lines and their order stay as they were. The file is copied to
# .env.before-<version> first, and put back from that copy if the rewrite fails.
kemlock_migrate_env() {
  local env_file=/opt/kemlock-server/.env prev="${1:-}" version="${KEMLOCK_VERSION:-}"
  KEMLOCK_ENV_CHANGED=0
  [[ -f "$env_file" ]] || return 0

  local from_old=0
  prev="$(printf '%s' "$prev" | tr -d '[:space:]')" || prev=""
  if [[ "$prev" =~ ^v?([0-9]+)\.([0-9]+) ]] && ((10#${BASH_REMATCH[1]} == 0 && 10#${BASH_REMATCH[2]} < 3)); then
    from_old=1
  fi
  if [[ -z "$version" ]]; then version="${prev#v}"; fi
  if [[ -z "$version" ]]; then version=update; fi

  # Where else a new name can be set: the service's Environment= (systemd only) and the TOML file.
  local unit_env="" toml_file="" data_folder=""
  if command -v systemctl >/dev/null 2>&1; then
    unit_env="$(systemctl show -p Environment kemlock-server 2>/dev/null)" || unit_env=""
  fi
  toml_file="$(kemlock_env_get "$env_file" KEMLOCK_CONFIG)"
  if [[ -z "$toml_file" ]]; then
    data_folder="$(kemlock_env_get "$env_file" KEMLOCK_DATA_FOLDER)"
    if [[ -z "$data_folder" ]] && ((from_old == 1)); then
      data_folder="$(kemlock_env_get "$env_file" DATA_FOLDER)"
    fi
    if [[ -z "$data_folder" ]]; then data_folder=/opt/kemlock-server/data; fi
    toml_file="${data_folder}/kemlock.toml"
  fi
  if [[ "$toml_file" != /* ]]; then toml_file="/opt/kemlock-server/${toml_file}"; fi

  local pair old new action why v summary="" warned="" tmp backup n map
  map="$(mktemp 2>/dev/null)" || {
    msg_error "Could not make a temporary file; ${env_file} was not checked for setting names of earlier releases"
    return 0
  }
  for pair in "${KEMLOCK_ENV_RENAMES[@]}"; do
    old="${pair%%=*}"
    new="${pair#*=}"
    grep -Eq "^[[:space:]]*${old}[[:space:]]*=" "$env_file" 2>/dev/null || continue
    why=-
    if [[ -z "$new" ]]; then
      action=drop
    else
      v=0
      if ((from_old == 1)) || kemlock_env_always_renamed "$old"; then
        v=1
      elif [[ "$old" == DATA_FOLDER ]]; then
        action="$(kemlock_env_get "$env_file" DATA_FOLDER)"
        if [[ "$action" == /opt/kemlock-server/data || "$action" == /opt/kemlock-server/data/ ]]; then v=1; fi
        action=""
      fi
      if ((v == 0)); then
        warned="${warned}${old} (now ${new}) "
        continue
      fi
      if kemlock_env_set_elsewhere "$env_file" "$new"; then
        action=shadowed
        why="$KEMLOCK_ENV_WHERE"
      else
        action=rename
      fi
    fi
    if ! printf '%s %s %s %s\n' "$old" "$action" "${new:--}" "$why" >>"$map"; then
      rm -f "$map"
      msg_error "Could not write a temporary file; ${env_file} was not changed"
      return 0
    fi
    summary="${summary}${old} "
  done

  if [[ -n "$warned" ]]; then
    local text="${env_file} still has settings from before 0.3.0 that the server does not read: ${warned% }. Rename each to its new name, or delete it, by hand; they were left as they are because the server has been running without them, and a renamed DATA_FOLDER, SMTP_* or SIGNUPS_* line could change what it does now."
    if declare -F msg_warn >/dev/null; then msg_warn "$text"; else echo "WARNING: $text" >&2; fi
  fi

  if [[ -z "$summary" ]]; then
    rm -f "$map"
    return 0
  fi

  # A backup is never overwritten: a second run for the same version gets a number.
  backup="${env_file}.before-${version}"
  n=1
  while [[ -e "$backup" ]]; do
    backup="${env_file}.before-${version}.${n}"
    n=$((n + 1))
  done
  if ! cp -p "$env_file" "$backup"; then
    rm -f "$map"
    msg_error "Could not copy ${env_file} to ${backup}; it was not changed, fix the old setting names by hand"
    return 0
  fi
  # The file holds secrets: the rewrite goes through a private temporary file and `cat >`, so the
  # file itself is kept, with its owner and mode.
  tmp="$(umask 077 && mktemp "${env_file}.XXXXXX" 2>/dev/null)" || {
    rm -f "$map"
    msg_error "Could not make a temporary file next to ${env_file}; it was not changed, fix the old setting names by hand"
    return 0
  }
  if ! awk '
    NR == FNR { act[$1] = $2; repl[$1] = $3; why[$1] = $4; next }
    {
      line = $0
      sub(/^[ \t]+/, "", line)
      eq = index(line, "=")
      if (eq == 0) { print; next }
      key = substr(line, 1, eq - 1)
      sub(/[ \t]+$/, "", key)
      if (!(key in act)) { print; next }
      ws = substr($0, 1, length($0) - length(line))
      if (act[key] == "rename") {
        print ws repl[key] substr(line, length(key) + 1)
        next
      }
      if (act[key] == "shadowed") {
        where = (why[key] == "unit") ? "in the service'"'"'s Environment=" : (why[key] == "toml") ? "in the config file" : "in this file"
        print "# " repl[key] " is set " where ", so this line is not needed:"
      } else print "# no longer read since 0.3.0, nothing replaces it:"
      print "# " $0
    }
  ' "$map" "$env_file" >"$tmp"; then
    rm -f "$tmp" "$map"
    msg_error "Could not rewrite ${env_file}; it was not changed (a copy is at ${backup}), fix the old setting names by hand"
    return 0
  fi
  if ! cat "$tmp" >"$env_file"; then
    # Part of the file may have been written: put the copy back.
    if cat "$backup" >"$env_file"; then
      msg_error "Could not rewrite ${env_file}; the old file was put back, fix the old setting names by hand"
    else
      msg_error "Could not rewrite ${env_file}, and it may be damaged: the old file is ${backup}, copy it back and fix the old setting names by hand"
    fi
    rm -f "$tmp" "$map"
    return 0
  fi
  rm -f "$tmp" "$map"
  KEMLOCK_ENV_CHANGED=1
  msg_ok "Renamed or commented out settings of earlier releases in ${env_file}: ${summary% } (the old file is ${backup})"
  return 0
}

# The version that is installed, as the last update or the install wrote it; empty when unknown.
kemlock_installed_version() {
  cat "$HOME/.kemlock-server" 2>/dev/null || true
}

update_deb_based() {
  if [[ ! -f /etc/systemd/system/kemlock-server.service ]]; then
    msg_error "No ${APP} Installation Found!"
    exit
  fi

  if check_for_gh_release "kemlock-server" "Arsslensoft/Klavidor-Server"; then
    kemlock_stage_release
    # Before the swap overwrites ~/.kemlock-server, and before the service is stopped, so nothing
    # in it can leave the service down. The running server keeps the environment it started with.
    kemlock_migrate_env "$(kemlock_installed_version)"

    msg_info "Stopping Service"
    systemctl stop kemlock-server
    msg_ok "Stopped Service"

    msg_info "Updating ${APP} to ${KEMLOCK_VERSION}"
    kemlock_swap_binaries
    msg_ok "Updated ${APP} to ${KEMLOCK_VERSION}"

    msg_info "Starting Service"
    systemctl start kemlock-server
    msg_ok "Started Service"

    # Only a Caddy that is on: one the admin turned off, for a proxy in front of the container,
    # stays off.
    if systemctl is-enabled --quiet caddy 2>/dev/null; then
      msg_info "Updating Caddy"
      $STD apt update
      $STD apt install -y --only-upgrade caddy
      msg_ok "Updated Caddy"
    fi
    msg_ok "Updated successfully!"
  else
    # Up to date, but .env may still carry names of an earlier release that this release does not
    # read (a container that was updated to 0.3.0 or later before this fix): fix them, and restart
    # only if the file changed, so the server reads it.
    kemlock_migrate_env "$(kemlock_installed_version)"
    if [[ "$KEMLOCK_ENV_CHANGED" == 1 ]]; then
      msg_info "Restarting Service"
      systemctl restart kemlock-server
      msg_ok "Restarted Service"
    fi
    msg_ok "${APP} is already up-to-date"
  fi
  exit
}

update_alpine() {
  if [[ ! -f /etc/init.d/kemlock-server ]]; then
    msg_error "No ${APP} Installation Found!"
    exit
  fi

  if check_for_gh_release "kemlock-server" "Arsslensoft/Klavidor-Server"; then
    kemlock_stage_release
    # Before the swap overwrites ~/.kemlock-server, and before the service is stopped, so nothing
    # in it can leave the service down. The running server keeps the environment it started with.
    kemlock_migrate_env "$(kemlock_installed_version)"

    msg_info "Stopping Service"
    rc-service kemlock-server stop -q
    msg_ok "Stopped Service"

    msg_info "Updating ${APP} to ${KEMLOCK_VERSION}"
    kemlock_swap_binaries
    msg_ok "Updated ${APP} to ${KEMLOCK_VERSION}"

    msg_info "Starting Service"
    rc-service kemlock-server start -q
    msg_ok "Started Service"

    # Only a Caddy that is on: one the admin took out of the default runlevel, for a proxy in
    # front of the container, stays off.
    if rc-update show default 2>/dev/null | grep -qw caddy; then
      msg_info "Updating Caddy"
      $STD apk -U upgrade caddy
      rc-service caddy restart -q
      msg_ok "Updated Caddy"
    fi
    msg_ok "Updated successfully!"
  else
    # Up to date, but .env may still carry names of an earlier release that this release does not
    # read (a container that was updated to 0.3.0 or later before this fix): fix them, and restart
    # only if the file changed, so the server reads it.
    kemlock_migrate_env "$(kemlock_installed_version)"
    if [[ "$KEMLOCK_ENV_CHANGED" == 1 ]]; then
      msg_info "Restarting Service"
      rc-service kemlock-server restart -q
      msg_ok "Restarted Service"
    fi
    msg_ok "${APP} is already up-to-date"
  fi
  exit
}

function update_script() {
  header_info
  check_container_storage
  check_container_resources
  run_os_update
}

start
build_container
description

msg_ok "Completed successfully!\n"
echo -e "${CREATING}${GN}${APP} setup has been successfully initialized!${CL}"
echo -e "${INFO}${YW}Access it using the following URL:${CL}"
echo -e "${TAB}${GATEWAY}${BGN}https://${IP}:8443${CL}"
echo -e "${INFO}${YW}The certificate is self-signed, so the browser warns once.${CL}"
# The setup code, read from the container's log: the first start logs it a moment after it listens.
if [[ "${var_os:-}" == "alpine" ]]; then
  log_cmd="cat /var/log/kemlock-server.log"
else
  log_cmd="journalctl -u kemlock-server -o cat --no-pager"
fi
setup_code=""
for _ in $(seq 1 30); do
  setup_code=$(pct exec "$CTID" -- sh -c "$log_cmd" 2>/dev/null |
    grep -oE 'setup code [0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}' | tail -n 1 | awk '{print $3}' || true)
  [[ -n "$setup_code" ]] && break
  sleep 1
done
if [[ -n "$setup_code" ]]; then
  echo -e "${INFO}${YW}The one-time setup code (the setup page asks for it):${CL} ${BGN}${setup_code}${CL}"
else
  echo -e "${INFO}${YW}No setup code in the log yet; read it in the container with:${CL}"
fi
echo -e "${TAB}${YW}A restart makes a new code until the first admin exists. Read the current one in the container with:${CL}"
echo -e "${TAB}${BGN}${log_cmd} | grep -i 'setup code' | tail -n 1${CL}"
