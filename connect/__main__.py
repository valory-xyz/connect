# -*- coding: utf-8 -*-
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

"""Run the connect agent server.

Started by the Pearl middleware as: <binary> --password-stdin, with the
keystore password written to stdin (one line, pipe closed after). The legacy
form <binary> --password <password> is still accepted, but argv is
world-readable via /proc/<pid>/cmdline for the whole process lifetime, so
stdin is the supported path (see OPE-1832).

cwd is the deployment build dir (contains ethereum_private_key.txt); all other
configuration arrives via environment variables (see config.py).
"""

import argparse
import getpass
import logging
import secrets
import sys
import threading
from pathlib import Path

import uvicorn
from mech_client import NonceRefused

from connect import workspace
from connect.activity import ActivityLog
from connect.call_log import IdFilter, install_filters
from connect.chat import ChatAgent, ChatMech
from connect.config import (
    AGENT_HTTP_PORT,
    AppConfig,
    BIND_HOST,
    configure_mech_indexers,
    load_config,
)
from connect.feed import Feed, LifetimeCount
from connect.guard import Guard
from connect.keystore import KeystoreError, load_account
from connect.launch_check import log_rpc_hosts
from connect.mech import MechService
from connect.run_goal import RunGoal
from connect.server.app import create_app
from connect.settings import (
    CHAT_MECH_MAX_PAYMENT,
    SETTINGS_FILE,
    SettingsStore,
    derive_mac_key,
    harness_unavailable_reason,
    ocb_chat_mech,
)
from connect.signer import Signer
from connect.wallet_value import WalletValuer, header_metrics

LOG_FORMAT = "[%(asctime)s] [%(levelname)s] [agent] %(message)s"

# how long the piped --password-stdin read may stall before a diagnostic is
# logged. Log-only: recovery from a hung boot is the middleware's job —
# olas-operate-middleware's HealthChecker restarts a deployment whose port
# never binds after PORT_UP_TIMEOUT_DEFAULT (300s, health_checker.py), not
# merely one failing /healthcheck — so this deadline must stay below 300s
# for the line to land in log.txt before the restart. It is what makes that
# restart loop diagnosable instead of silent.
PASSWORD_STDIN_WARN_SECONDS = 60.0

# the stall watchdog's thread and main() may both run setup_logging at once
_LOGGING_SETUP = threading.Lock()


def setup_logging(level: str = "info") -> logging.Logger:
    """Set up logging to log.txt and stderr in the SDK format.

    Not basicConfig: that no-ops once the root has a handler, and importing
    mech-client already leaves one (open-aea's import-time setup_logger, via
    olas-operate-middleware), so log.txt was never opened and no filter ran.
    That stray handler, and any other plain StreamHandler a basicConfig call
    left, is removed: it is a second, unfiltered stderr copy of every line.
    Handlers of any other type an embedder installed (pytest's caplog among
    them) are kept, which basicConfig(force=True) would not do.

    Safe to call more than once: the handlers are installed only while no
    root handler carries Connect's filters (and delay=True keeps log.txt
    unopened until the first line), but the level is applied
    unconditionally. The stall watchdog may configure logging before main()
    knows the operator's level, and that early call must not pin it.
    """
    root = logging.getLogger()
    with _LOGGING_SETUP:
        _install_handlers(root)
    root.setLevel(getattr(logging, level.upper()))
    route_mech_client_logs()
    return logging.getLogger("agent")


def _install_handlers(root: logging.Logger) -> None:
    """Put Connect's two filtered handlers on `root` once, replacing plain ones."""
    if any(_is_connect_handler(h) for h in root.handlers):
        return
    # the exact type: caplog's and other embedders' handlers subclass it
    plain = [
        h
        for h in root.handlers
        if type(h) is logging.StreamHandler  # pylint: disable=unidiomatic-typecheck
    ]
    for stray in plain:
        root.removeHandler(stray)
    formatter = logging.Formatter(LOG_FORMAT)
    for handler in (
        logging.FileHandler(Path.cwd() / "log.txt", encoding="utf-8", delay=True),
        logging.StreamHandler(),
    ):
        handler.setFormatter(formatter)
        root.addHandler(install_filters(handler))


def _is_connect_handler(handler: logging.Handler) -> bool:
    """Return whether `handler` is one setup_logging installed."""
    return any(isinstance(f, IdFilter) for f in handler.filters)


def route_mech_client_logs() -> None:
    """Send mech-client's log records through the root handlers into log.txt.

    mech-client gives its ``mech_client`` logger its own stdout handler and
    turns propagation off, so its warnings (a failed Valory Mech Check among
    them) would never reach log.txt. Its handler is swapped for a
    NullHandler rather than removed: mech-client's own setup skips a logger
    that already has handlers, so a later call cannot undo this.
    """
    mech_logger = logging.getLogger("mech_client")
    mech_logger.handlers = [logging.NullHandler()]
    mech_logger.propagate = True


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse args."""
    parser = argparse.ArgumentParser(prog="connect")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--password",
        help="keystore password (visible in the process argv; prefer --password-stdin)",
    )
    source.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the keystore password from stdin, until EOF (docker-style)",
    )
    return parser.parse_args(argv)


def resolve_password(argv: list[str] | None = None) -> str | None:
    r"""Parse argv and resolve the keystore password; None (already logged) on failure.

    With --password-stdin the password is the whole of piped stdin up to EOF
    (`docker login --password-stdin` semantics: the writer closes the pipe to
    terminate the read) — exactly one trailing LF or CRLF stripped (a Windows
    writer's text-mode pipe turns "\n" into "\r\n"), everything else kept, so
    embedded newlines survive — or, on an interactive TTY, a hidden
    "Enter password:" prompt (a deliberate deviation from docker, which never
    prompts; prompt entry is inherently single-line). A bare trailing CR with
    no LF is kept — only "\n" and "\r\n" are terminators. A piped read
    stalled past PASSWORD_STDIN_WARN_SECONDS (writer never closes its end)
    logs a diagnostic but keeps waiting — see the constant's comment.
    Failure means an empty password from any source, or a read that died
    (EOF at the prompt, Ctrl-C, closed descriptor, no stdin handle at all,
    undecodable bytes); it is logged here because it happens before the
    configured logger exists, and a crash on this path would otherwise never
    reach log.txt.
    """
    args = parse_args(argv)
    try:
        if not args.password_stdin:
            password: str = args.password
        elif sys.stdin.isatty():
            password = getpass.getpass("Enter password: ")
        else:
            watchdog = threading.Timer(
                PASSWORD_STDIN_WARN_SECONDS,
                lambda: setup_logging().warning(
                    "still no password on stdin after %.0fs — is the writer "
                    "closing the pipe? (the read blocks until EOF)",
                    PASSWORD_STDIN_WARN_SECONDS,
                ),
            )
            watchdog.daemon = True
            watchdog.start()
            try:
                raw = sys.stdin.read()
            finally:
                watchdog.cancel()
            password = raw[:-2] if raw.endswith("\r\n") else raw.removesuffix("\n")
    except (AttributeError, EOFError, KeyboardInterrupt, OSError, ValueError) as e:
        setup_logging().error(
            "failed to read the keystore password: %s", type(e).__name__
        )
        return None
    if not password:
        setup_logging().error(
            "no keystore password received (empty --password value or stdin)"
        )
        return None
    return password


def resolve_ocb_mech(config: AppConfig) -> str | None:
    """Return OCB's model here: the instance chain's chat mech, override first.

    Called once at boot; the availability rule and the launch line both read
    its answer. When there is none, it logs why, since the operator otherwise
    sees only `model_unavailable`; an override that cannot apply is logged too.
    """
    logger = logging.getLogger("agent")
    chain = config.instance_chain
    for other in sorted(set(config.ocb_chat_mech_overrides) - {chain}):
        logger.warning(
            "OCB_CHAT_MECH_%s has no effect: %s",
            other.upper(),
            (
                "no single instance chain"
                if chain is None
                else f"this instance runs on {chain}"
            ),
        )
    mech = ocb_chat_mech(chain, config.ocb_chat_mech_overrides)
    if chain is None:
        logger.warning(
            "OCB has no chat mech: no single instance chain (chains with a safe: %s)",
            config.safe_chains or "none",
        )
    elif mech is None:
        logger.warning(
            "OCB has no chat mech: %s has no confirmed one and OCB_CHAT_MECH_%s is not set",
            chain,
            chain.upper(),
        )
    return mech


def chat_mech(chain: str | None, mech: str | None) -> ChatMech | None:
    """Return the chat mech the Pearl chat pays on `chain`, if it has one and a cap."""
    if chain is None or mech is None:
        return None
    cap = CHAT_MECH_MAX_PAYMENT.get((chain, mech.lower()))
    if cap is None:
        logging.getLogger("agent").error(
            "the chat is off: chat mech %s on %s has no CHAT_MECH_MAX_PAYMENT "
            "(an OCB_CHAT_MECH_%s override has no known cap)",
            mech,
            chain,
            chain.upper(),
        )
        return None
    return ChatMech(chain, mech, cap)


def main(argv: list[str] | None = None) -> int:  # pylint: disable=too-many-locals
    """Run the agent server; return the process exit code."""
    password = resolve_password(argv)
    if password is None:
        return 1

    try:
        config = load_config()
    except ValueError as e:
        setup_logging().error("configuration error: %s", e)
        return 1

    logger = setup_logging(config.log_level)
    configure_mech_indexers()
    logger.info("connect starting")

    try:
        account = load_account(password)
    except KeystoreError as e:
        logger.error("keystore error: %s", e)
        return 1
    logger.info("agent EOA: %s", account.address)
    logger.info("configured chains: %s", sorted(config.chains) or "none")
    log_rpc_hosts(config)

    activity = ActivityLog(config.store_path, RunGoal(config.minutes_per_run))
    feed = Feed(config.store_path, LifetimeCount(config.store_path))
    ocb_mech = resolve_ocb_mech(config)
    settings_store = SettingsStore(
        config.store_path / SETTINGS_FILE,
        derive_mac_key(account),
        activity,
        unavailable=lambda harness: harness_unavailable_reason(
            harness, ocb_mech, sys.platform
        ),
    )
    guard = Guard(settings_store, config, agent_signer=account.address)
    signer = Signer(account=account, config=config, activity=activity, guard=guard)
    valuer = WalletValuer(config, signer)
    activity.set_metrics(lambda: header_metrics(feed.count, valuer))
    try:
        mech = MechService(signer, config, activity, guard)
    except NonceRefused as e:  # another Connect holds STORE_PATH's mech queue
        logger.error("mech queue store is locked: %s", e)
        return 1
    logger.info("guardrail mode: %s", guard.mode())
    token = secrets.token_urlsafe(32)

    # readiness gates the healthcheck: Pearl starts the Claude session (POST
    # /session) as soon as we report healthy, so we must not claim health until
    # the workspace that session opens into actually exists — without .mcp.json
    # and the skills, the session cannot reach the signer at all. A failure
    # here keeps the server up but unhealthy (an agent the operator can see
    # beats a crash loop the middleware just keeps restarting); the workspace
    # re-attempts its own population on every /healthcheck, so a condition that
    # clears by itself heals without a restart.
    agent_workspace = workspace.Workspace(
        config.store_path, token, ocb_mech, record_key=derive_mac_key(account)
    )
    agent_workspace.ensure()

    # Pearl reads it whatever our health, so write it even on a degraded boot.
    # A dead disk must not take the process down with it. This first write
    # also adopts the minutes per run the user set before a restart.
    activity.write_performance()

    app = create_app(
        signer=signer,
        config=config,
        activity=activity,
        token=token,
        guard=guard,
        settings_store=settings_store,
        mech=mech,
        workspace=agent_workspace,
        feed=feed,
        valuer=valuer,
        chat=ChatAgent(chat_mech(config.instance_chain, ocb_mech)),
    )

    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=BIND_HOST,
            port=AGENT_HTTP_PORT,
            log_level=config.log_level,
            # Pearl polls /healthcheck every 5s; access logging would flood
            # log.txt with poll lines. Signing actions have their own audit
            # log. Enable request lines only when debugging.
            access_log=config.log_level == "debug",
        )
    )

    logger.info("serving on http://%s:%s", BIND_HOST, AGENT_HTTP_PORT)
    server.run()  # handles SIGTERM/SIGINT itself
    logger.info("connect stopped")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
