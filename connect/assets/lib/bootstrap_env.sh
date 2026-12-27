#!/usr/bin/env bash
# ------------------------------------------------------------------------------
#
#   Copyright 2026 Valory AG
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
#
# ------------------------------------------------------------------------------
#
# Create-if-missing / reuse-if-present virtualenv for a skill's scripts, plus
# the TLS trust store they need. Each skill wraps this with its own packages:
#
#   bash bootstrap_env.sh <skill> <venv-override-var> <sentinel> <package>...
#
# CONNECT_PYTHON names the interpreter that builds the venv; by default it is
# the newest of python3.13/3.12/3.11 that can build a venv, else python3. A
# wrapper that needs a minimum Python sets CONNECT_MIN_PYTHON (e.g. 3.11); it
# is checked only when the venv must be built or installed into, and a
# healthy venv that meets it is reused, never rebuilt for a newer Python.
#
# Everything human-readable goes to stderr; stdout carries only shell
# assignments, so the eval above is safe and the script can still be run on
# its own to see what it would do.
#
# The venv is `.venv` at the workspace ROOT — not the skills directories, which
# the server overwrites on every boot. See SKILL.md for the rest; the one thing
# not written there is why certifi is exported on every run and not only at
# creation: a reused venv needs it just as much.

set -euo pipefail

SKILL="$1"
VENV_OVERRIDE="$2"
SENTINEL="$3"
shift 3

# `eval "$(...)"` throws the exit status away — it only sees stdout, and
# `eval ""` succeeds — so a failed install would leave $PY unset while the
# caller carried on. Emitting a failing command makes that eval fail loudly.
trap 'echo "echo \"$SKILL: bootstrap FAILED, see errors above\" >&2; false"' ERR

# A trust-store variable naming a path that is not there fails every TLS
# handshake, pip's included; it is dropped here rather than handed on. Any
# path that is there is kept: a CA directory is a valid trust store too.
for CERT_VAR in SSL_CERT_FILE REQUESTS_CA_BUNDLE; do
  CERT_PATH="$(printenv "$CERT_VAR" || true)"
  if [ -n "$CERT_PATH" ] && [ ! -e "$CERT_PATH" ]; then
    echo "$SKILL: ignoring $CERT_VAR, which names a missing path" >&2
    unset "$CERT_VAR"
  fi
done

# Whether a file is there, as far as this process can see. A sandbox that
# denies a file denies its metadata too, so `-e` is false while its directory
# still lists it: that file is there. Only a directory this process may not
# list hides what is in it. The Python client's `_present` says the same.
present() {
  [ -e "$1" ] && return 0
  # grep reads all of ls's output (no -q), so pipefail sees no SIGPIPE
  ls -A "$(dirname "$1")" 2>/dev/null | grep -xF "$(basename "$1")" >/dev/null
}

# Whether a directory is the workspace root: it holds the pearl-connect skill
# (the server installs it there on every boot, so this needs no read of the
# token-holding .mcp.json) or a .mcp.json. The Python client's
# `find_workspace` takes the same nearest match, so without OCB_MCP_CONFIG
# the venv and the skills' state land in one directory.
is_workspace() {
  [ -d "$1/.claude/skills/pearl-connect" ] || [ -d "$1/.agents/skills/pearl-connect" ] ||
    present "$1/.mcp.json"
}

# Walk up from a directory to the first workspace root.
find_up() {
  local dir
  dir="$(cd "$1" 2>/dev/null && pwd)" || return 1
  while :; do
    if is_workspace "$dir" 2>/dev/null; then
      printf '%s\n' "$dir"
      return 0
    fi
    [ "$dir" = "/" ] && return 1
    dir="$(dirname "$dir")"
  done
}

refuse() {
  printf 'echo %q >&2; false\n' "$SKILL: $1"
  exit 1
}

# A config the scripts would read but may not is refused here, before any
# venv work, as the Python client refuses it: Connect's address and token
# would be unknown, and nothing else may stand in for it. Readable means it
# opens for reading (a sandbox can deny that while `-r` says yes).
refuse_unreadable() {
  if ! { : <"$1"; } 2>/dev/null; then
    refuse "$1 is there but this process may not read it; let it read the file, or name a config it may read in OCB_MCP_CONFIG"
  fi
}

OVERRIDDEN="$(printenv "$VENV_OVERRIDE" || true)"
# OCB_MCP_CONFIG names this session's own MCP config (a harness sets it). It
# gives the scripts Connect's URL and token, and its directory is the
# session folder, so the venv goes there. A harness that sets it writes the
# config into the agent's own writable directory, while the workspace root
# the markers below would find (the skills' folder or above) may be mounted
# read-only by that harness's sandbox; the Python client's `session_folder`
# takes the same directory (skills' state stays at the workspace root, the
# client's `find_workspace`). Set, it must be there and
# readable: the scripts never fall back from it to the workspace's root token.
SESSION_CONFIG="${OCB_MCP_CONFIG-}"
if [ "${OCB_MCP_CONFIG+x}" = x ]; then
  if [ -z "$SESSION_CONFIG" ]; then  # as the client refuses it
    refuse "OCB_MCP_CONFIG is set but empty; name the session's config, or unset it"
  fi
  if ! present "$SESSION_CONFIG"; then
    refuse "OCB_MCP_CONFIG names $SESSION_CONFIG, which is not there; nothing else is used in its place"
  fi
  refuse_unreadable "$SESSION_CONFIG"
fi
# The session config's directory when one is named (above); else the cwd
# first, matching the Python client's search, then the script's own
# location, so invoking it by absolute path from elsewhere still works.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -n "$SESSION_CONFIG" ]; then
  WORKSPACE="$(cd "$(dirname "$SESSION_CONFIG")" 2>/dev/null && pwd -P || true)"
else
  WORKSPACE="$(find_up "$PWD" || find_up "$SCRIPT_DIR" || true)"
fi
# without a session config the scripts read the workspace's own .mcp.json,
# wherever the venv is
if [ -z "$SESSION_CONFIG" ] && [ -n "$WORKSPACE" ] && present "$WORKSPACE/.mcp.json"; then
  refuse_unreadable "$WORKSPACE/.mcp.json"
fi
if [ -n "$OVERRIDDEN" ]; then
  VENV="$OVERRIDDEN"
else
  if [ -z "$WORKSPACE" ]; then
    echo "$SKILL: neither the current directory nor this script's own, nor" \
      "any of their parents, holds the installed skills (or .mcp.json), so" \
      "the agent workspace could not be located — run this from" \
      "inside the workspace, or set $VENV_OVERRIDE to choose the" \
      "venv location yourself" >&2
    false  # not `exit 1`: an explicit exit does NOT fire the ERR trap
  fi
  VENV="$WORKSPACE/.venv"
fi
PY="$VENV/bin/python"
# `python3 -m venv` creates bin/python BEFORE the packages go in, so the
# interpreter proves nothing about whether the venv is usable. This sentinel
# lands only once the installs succeed, so a half-built venv retries (pip is
# idempotent) instead of being reused forever with missing imports.
READY="$VENV/$SENTINEL"

# CONNECT_PYTHON first (a harness points it at its own interpreter); else the
# newest versioned python3 that can build a venv, since a bare python3 is
# often older than the 3.11 the shared venv needs; else python3. "Can build"
# means venv and ensurepip import: Debian ships ensurepip separately, and an
# interpreter without it would `venv --clear` a working venv before failing.
PYTHON="${CONNECT_PYTHON:-}"
if [ -z "$PYTHON" ]; then
  PYTHON=python3
  for CANDIDATE in python3.13 python3.12 python3.11; do
    if command -v "$CANDIDATE" >/dev/null 2>&1 &&
      "$CANDIDATE" -c 'import venv, ensurepip' 2>/dev/null; then
      PYTHON="$CANDIDATE"
      break
    fi
  done
fi
# a bin/python that cannot run (its base Python is gone) is rebuilt, ready or not
BROKEN=""
if { [ -L "$PY" ] || [ -x "$PY" ]; } && ! "$PY" -c pass 2>/dev/null; then
  BROKEN=1
fi
if [ ! -f "$READY" ] || [ -n "$BROKEN" ]; then
  # major * 100 + minor, so two versions compare as integers
  VERSION_QUERY='import sys; print(sys.version_info[0] * 100 + sys.version_info[1])'
  CHOSEN="$("$PYTHON" -c "$VERSION_QUERY" 2>/dev/null || true)"
  REBUILD="$BROKEN"
  CHECKED="$PYTHON"
  CHECKED_VERSION="$CHOSEN"
  MIN="${CONNECT_MIN_PYTHON:-}"
  MIN_VERSION=0
  if [ -n "$MIN" ]; then
    MIN_VERSION=$((${MIN%%.*} * 100 + ${MIN#*.}))
  fi
  # A healthy venv (runs, has pip) that meets the floor is reused as it is,
  # whatever newer interpreter is about: the venv is shared, and `--clear`
  # would remove the other skills' packages, for good if pip then fails.
  # Otherwise rebuild only upward; a pip-less venv holds no install.
  if [ -z "$BROKEN" ] && [ -x "$PY" ]; then
    BUILT_WITH="$("$PY" -c "$VERSION_QUERY" 2>/dev/null || true)"
    if [ -x "$VENV/bin/pip" ] && [[ $BUILT_WITH =~ ^[0-9]+$ ]] &&
      ((BUILT_WITH >= MIN_VERSION)); then
      CHECKED="$PY"
      CHECKED_VERSION="$BUILT_WITH"
    elif [[ $BUILT_WITH =~ ^[0-9]+$ && $CHOSEN =~ ^[0-9]+$ ]] &&
      ((CHOSEN > BUILT_WITH)); then
      REBUILD=1
    elif [ -x "$VENV/bin/pip" ]; then
      # pip installs into this venv as it is, so the floor applies to its Python
      CHECKED="$PY"
      CHECKED_VERSION="$BUILT_WITH"
    elif [[ $BUILT_WITH =~ ^[0-9]+$ && $CHOSEN =~ ^[0-9]+$ &&
      $BUILT_WITH != "$CHOSEN" ]]; then
      REBUILD=1
    fi
  fi
  if [ -n "$MIN" ] && ! { [[ $CHECKED_VERSION =~ ^[0-9]+$ ]] &&
    ((CHECKED_VERSION >= MIN_VERSION)); }; then
    FOUND="$("$CHECKED" --version 2>/dev/null || true)"
    MSG="$SKILL: needs Python $MIN+ to build its venv, but $CHECKED is ${FOUND:-not a runnable Python}"
    printf 'echo %q >&2; false\n' "$MSG"
    exit 1
  fi
  if [ -n "$REBUILD" ]; then
    # `--clear` empties the directory, so only a venv is cleared
    if [ ! -f "$VENV/pyvenv.cfg" ]; then
      MSG="$SKILL: $VENV needs a rebuild but has no pyvenv.cfg, so it is not cleared; remove it or set $VENV_OVERRIDE to another path"
      printf 'echo %q >&2; false\n' "$MSG"
      exit 1
    fi
    echo "$SKILL: rebuilding venv at $VENV with $("$PYTHON" --version)" >&2
    "$PYTHON" -m venv --clear "$VENV" >&2
  fi
fi

# Gate on pip, not just the interpreter. A `python3 -m venv` that dies at the
# ensurepip step (Debian/Ubuntu ship it as a separate python3-venv package)
# still leaves an executable bin/python behind, so checking the interpreter
# alone skips this branch forever after, and every later run reports only
# "bin/pip: No such file or directory" — burying the actionable error the
# first attempt printed. Re-running the create is what keeps that message.
if [ ! -x "$PY" ] || [ ! -x "$VENV/bin/pip" ]; then
  echo "$SKILL: creating venv at $VENV" >&2
  "$PYTHON" -m venv "$VENV" >&2
fi
if [ ! -f "$READY" ]; then
  echo "$SKILL: installing dependencies into $VENV" >&2
  "$VENV/bin/pip" install -q --upgrade pip >&2
  "$VENV/bin/pip" install -q "$@" >&2
  touch "$READY"
  echo "$SKILL: venv ready" >&2
else
  echo "$SKILL: reusing venv at $VENV" >&2
fi

CA_BUNDLE="$("$PY" -c 'import certifi; print(certifi.where())')"

echo "export PY=$(printf '%q' "$PY")"
echo "export SSL_CERT_FILE=$(printf '%q' "$CA_BUNDLE")"
echo "export REQUESTS_CA_BUNDLE=$(printf '%q' "$CA_BUNDLE")"
