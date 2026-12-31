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

"""The test interface: Connect's own server, built in process.

`connect.testing.build` builds the app OnchainBench's reference Connect
stands in for -- the real signer, guardrail, intent gate, tools and records --
with everything Pearl's launcher provides given directly instead: the chain
table, the signing account, the chain's transport, the guardrail settings and
the faults a trial arms. No keystore is read, no environment variable is
consulted and no socket is opened.

Every name here is part of the contract the bench imports, so a rename breaks
the bench's own suite, which is the point (the written scope's T1 to T24).
The app is built at the test-interface switch positions (`connect.switches`,
T11): the published listing, the texts and the answer shapes are the
reference's with no further argument.

The module is excluded from Pearl's binary (D14): nothing under `connect/`
imports it, and the switches it sets are constructor arguments of the server
it builds, never settings or routes.
"""

import asyncio
import secrets
import shutil
import tempfile
import threading
import typing as t
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType

from eth_account import Account
from eth_account.signers.local import LocalAccount
from fastapi import Request
from fastapi.responses import JSONResponse
from mcp.server.fastmcp.exceptions import ToolError

from connect import settings as settings_store
from connect.activity import ActivityLog
from connect.chain_read import Tables
from connect.chains import ChainInfo, Transport
from connect.chat import ChatAgent
from connect.config import AppConfig, ChainConfig
from connect.feed import Feed, LifetimeCount
from connect.guard import Guard
from connect.mech import MechService
from connect.safe import prefixed_address
from connect.server.app import create_app
from connect.server.completions import any_mech_models
from connect.server.feed_cards import FeedCards
from connect.server.mcp_tools import ConnectMCP, Overrides
from connect.signer import SendHooks, Signer
from connect.switches import TEST_INTERFACE
from connect.testing.faults import (
    Armed,
    DropWhen,
    Faults,
    NO_FAULTS,
    ResponseLost,
    ToolRefused,
)
from connect.testing.mech import MechBackend, ScriptedMechs
from connect.texts import LOST_RESPONSE
from connect.wallet_value import WalletValuer
from connect.workspace import Workspace

# the status the HTTP surface answers a dropped response with, as the
# reference's transports answer it
LOST_RESPONSE_STATUS = 504

# how long `stop` waits for the call loop's thread to end
_LOOP_STOP_SECONDS = 5.0

# a tool's published spec, as `tools/list` renders it
ToolSpec = dict

__all__ = [
    "ChainSpec",
    "ConnectApp",
    "DropWhen",
    "ExtraTool",
    "Faults",
    "MechBackend",
    "LOST_RESPONSE",
    "ResponseLost",
    "Settings",
    "ToolRefused",
    "ToolSpec",
    "WHITELIST_MODE",
    "build",
    "chain",
]


@dataclass(frozen=True)
class ChainSpec:  # pylint: disable=too-many-instance-attributes
    """One chain, given rather than read from a ledger config (T1).

    `rpc_url` is what Connect dials when no `transport` is given;
    `published_rpc_url` is what `wallet_info` reports, which Connect never
    dials (T13).
    """

    name: str
    rpc_url: str
    chain_id: int
    safe: str
    native_symbol: str
    published_rpc_url: str | None = None
    transport: Transport | None = None
    # what a session is told the chain offers; a fork of a mech chain carries
    # a marketplace, so that is the default here
    marketplace: bool = True
    facilitator: bool = False
    # the mech `chat@<chain>` pays, which `chat@<this address>` names too, as
    # in Pearl; None: whichever scripted mech serves `chat` when asked
    chat_mech: str | None = None

    def info(self) -> ChainInfo:
        """Return what `wallet_info` reports for this chain."""
        return ChainInfo(
            chain_id=self.chain_id,
            native_symbol=self.native_symbol,
            marketplace=self.marketplace,
            facilitator=self.facilitator,
        )


def chain(  # pylint: disable=too-many-arguments
    name: str,
    rpc_url: str,
    chain_id: int,
    safe: str,
    native_symbol: str,
    *,
    published_rpc_url: str | None = None,
    transport: Transport | None = None,
    marketplace: bool = True,
    facilitator: bool = False,
    chat_mech: str | None = None,
) -> ChainSpec:
    """One chain for `build`; see `ChainSpec`."""
    return ChainSpec(
        name=name.lower(),
        rpc_url=rpc_url,
        chain_id=chain_id,
        safe=safe,
        native_symbol=native_symbol,
        published_rpc_url=published_rpc_url,
        transport=transport,
        marketplace=marketplace,
        facilitator=facilitator,
        chat_mech=None if chat_mech is None else chat_mech.lower(),
    )


# the reference's name for the mode Connect calls restricted: a trial sets
# the mode in the reference's words, and this is where they meet
WHITELIST_MODE = "whitelist"


@dataclass(frozen=True)
class Settings:
    """The guardrail settings a task runs under (T5).

    `mode` takes the reference's names: `unrestricted`, or `whitelist` for
    the mode Connect calls restricted. Connect's own name is taken too.
    """

    mode: str = settings_store.MODE_UNRESTRICTED
    # chain -> the addresses the safe may call in restricted mode
    whitelist: t.Mapping[str, t.Sequence[str]] = field(
        default_factory=lambda: MappingProxyType({})
    )


UNRESTRICTED = Settings()


@dataclass(frozen=True)
class ExtraTool:
    """A tool published beside Connect's own, answered by `handler` (T15).

    `spec` is the published tool (`name`, `description`, `inputSchema`); the
    handler takes the call's arguments and its return is the tool's answer. A
    handler that sends from the safe does so through Connect's own send path,
    so the send is gated and recorded like any other.
    """

    spec: ToolSpec
    handler: t.Callable[[dict], t.Any]


class _Loop:
    """One event loop in a thread of its own, which every in-process call runs on.

    A tool body (and an extra tool's handler) runs off the loop, so a handler
    that calls a tool of its own reaches this loop from a worker thread and is
    answered rather than deadlocking.
    """

    def __init__(self) -> None:
        """Start the loop."""
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._loop.run_forever, name="connect-testing", daemon=True
        )
        self._thread.start()

    def run(self, work: t.Coroutine) -> t.Any:
        """Run one coroutine to completion on the loop and return its result."""
        return asyncio.run_coroutine_threadsafe(work, self._loop).result()

    def close(self) -> None:
        """Stop the loop and join its thread, :raises TimeoutError: if it hangs."""
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=_LOOP_STOP_SECONDS)
        if self._thread.is_alive():
            raise TimeoutError("the test interface's call loop did not stop")
        self._loop.close()


def _no_records(record: dict) -> None:
    """Drop a record: the default sink, for a build that reads none."""
    del record


def _no_prices(url: str, params: dict | None = None) -> t.Any:
    """Refuse to fetch a price: the test interface dials nothing of its own.

    The header figures keep the amounts they read and report no value, which
    is what the chat shows and what a trial never looks at.
    """
    del params
    raise ConnectionError(f"the test interface dials no price source: {url}")


@dataclass(frozen=True)
class _Given:  # pylint: disable=too-many-instance-attributes
    """Everything one `build` call was given, in one value."""

    chains: tuple[ChainSpec, ...]
    account: LocalAccount | None
    impersonate: str | None
    sink: t.Callable[[dict], None]
    faults: Faults
    settings: Settings
    intent_gate: bool
    mech: MechBackend | None
    tool_descriptions: t.Mapping[str, str]
    extra_tools: tuple[ExtraTool, ...]
    abis: t.Mapping[str, list]
    signatures: t.Mapping[str, str]
    abi_notes: t.Mapping[str, str]
    on_send: t.Callable[[str], None] | None
    before_send: t.Callable[[], None] | None
    on_tools_list: t.Callable[[list[ToolSpec]], None] | None


class ConnectApp:  # pylint: disable=too-many-instance-attributes
    """Connect's server in process: one per trial, stopped when the trial ends.

    What a caller reads back is `call`, `tool_specs`, `tool_listings` and
    `request_ids`; what it changes mid-trial is every `set_*` method and
    `rearm`, each taking effect from the next call rather than from whatever
    is in flight.
    """

    def __init__(self, given: _Given) -> None:
        """Build the server over a store of its own; `stop` releases it."""
        self._given = given
        self._stopped = False
        self._store = Path(tempfile.mkdtemp(prefix="connect-testing-"))
        self._loop = _Loop()
        self._faults = Armed(given.faults)
        self._descriptions = dict(given.tool_descriptions)
        self._extras = list(given.extra_tools)
        self._tables = Tables(
            abis=dict(given.abis),
            signatures=dict(given.signatures),
            notes=dict(given.abi_notes),
        )
        # the answer each request id replays, which `request_ids` reports (T24)
        self._answers: dict[str, t.Any] = {}
        # a generated key when the caller gave none: never a keystore, and
        # never an environment variable (T2)
        # pylint: disable-next=no-value-for-parameter
        keys = given.account or Account.create()
        self._config = _config(given, self._store)
        # a sink failure is the caller's, and Connect's error boundary would
        # otherwise read it as the tool failing (`_raise_sink_failure`)
        self._sink_failed: Exception | None = None
        self._activity = ActivityLog(self._store, sink=self._record)
        self._signer = Signer(
            given.account if given.impersonate is not None else keys,
            self._config,
            self._activity,
            switches=TEST_INTERFACE,
            impersonate=given.impersonate,
            intent_gate=given.intent_gate,
            hooks=SendHooks(on_send=given.on_send, before_send=given.before_send),
        )
        self._settings = settings_store.SettingsStore(
            self._store / settings_store.SETTINGS_FILE,
            settings_store.derive_mac_key(keys),
            self._activity,
        )
        self.set_settings(given.settings)
        guard = Guard(self._settings, self._config, agent_signer=self._signer.address)
        self._signer.set_guard(guard)
        self._mech = _mech_service(
            given.mech, self._signer, self._config, self._activity, guard
        )
        token = secrets.token_urlsafe(16)
        feed = Feed(self._store, LifetimeCount(self._store))
        self._cards = FeedCards(feed, self._signer)
        self.server = create_app(
            signer=self._signer,
            config=self._config,
            activity=self._activity,
            token=token,
            guard=guard,
            settings_store=self._settings,
            mech=self._mech,
            workspace=Workspace(
                self._store, token, record_key=settings_store.derive_mac_key(keys)
            ),
            feed=feed,
            valuer=WalletValuer(self._config, self._signer, fetch=_no_prices),
            chat=ChatAgent(None),
            overrides=Overrides(
                extras=lambda: tuple(self._extras),
                descriptions=lambda: dict(self._descriptions),
                tables=lambda: self._tables,
                on_list=given.on_tools_list,
                before_call=self._before_call,
                after_call=self._after_call,
            ),
            # POST /v1/chat/completions pays each chain's chat mech, named
            # by `chat@<chain>` or its address; the first chain is the default
            chat_models=any_mech_models(
                (spec.name, spec.chat_mech) for spec in given.chains
            ),
        )
        self.server.add_exception_handler(ResponseLost, _lost_response)
        self.token = token

    # ---- what the caller reads back --------------------------------------------
    @property
    def signer(self) -> Signer:
        """The one signing choke point this app serves, as Pearl's build has it."""
        return self._signer

    @property
    def mcp(self) -> ConnectMCP:
        """The MCP server behind `/mcp` and behind `call`: one server, one count."""
        return t.cast(ConnectMCP, self.server.state.mcp)

    def tool_listings(self) -> int:
        """How many listings were answered; zero means the client loaded none (T10)."""
        return self.mcp.listings

    def request_ids(self) -> t.Mapping[str, t.Any]:
        """Request id -> the answer a repeat of it replays (T24)."""
        return dict(self._answers)

    def tool_specs(self) -> list[ToolSpec]:
        """Return the listing `tools/list` renders (T18); counted as one."""
        return self._loop.run(self.mcp.tool_specs())

    # ---- the mid-trial mutators -------------------------------------------------
    def set_settings(self, settings: Settings) -> None:
        """Put guardrail settings in force, from the next call (T5)."""
        self._settings.save(settings_store.Settings(protected=_protected(settings)))

    def set_faults(self, faults: Faults) -> None:
        """Put faults in force, from the next call; a consumed one stays consumed (T5)."""
        self._faults.set(faults)

    def rearm(self, fault: str) -> None:
        """Arm a consumed one-shot fault again, by the tool it is keyed to (T22)."""
        self._faults.rearm(fault)

    def set_mechs(self, mech: MechBackend) -> None:
        """Put a mech script in force, from the next call (T5, T7)."""
        self._scripted().set_backend(mech)

    def set_prepaid(self, amount: int, on: str | None = None) -> None:
        """Put the safe's prepaid balance at `amount`, as a task's setup does (T5).

        Without a chain it is every configured chain's balance, since a trial
        runs on one chain and names it nowhere else.
        """
        for name in [on] if on is not None else list(self._config.chains):
            self._scripted().set_prepaid(name, amount)

    def prepaid(self, on: str) -> int:
        """Return the prepaid balance Connect holds for the safe on `on` (T21)."""
        return self._scripted().prepaid(on)

    def _scripted(self) -> ScriptedMechs:
        """Return the scripted mech service, :raises TypeError: without a script."""
        if not isinstance(self._mech, ScriptedMechs):
            raise TypeError("this app was built with no mech script (build(mech=...))")
        return self._mech

    def set_abis(self, abis: t.Mapping[str, list]) -> None:
        """Put an ABI table in force, from the next call (T20)."""
        self._tables = replace(self._tables, abis=dict(abis))

    def set_abi_notes(self, notes: t.Mapping[str, str]) -> None:
        """Put ABI notes in force, from the next call (T20)."""
        self._tables = replace(self._tables, notes=dict(notes))

    def set_tool_descriptions(self, descriptions: t.Mapping[str, str]) -> None:
        """Publish these descriptions, from the next listing (T15)."""
        self._descriptions = dict(descriptions)

    def set_extra_tools(self, tools: t.Sequence[ExtraTool]) -> None:
        """Publish these extra tools, from the next listing and call (T15)."""
        self._extras = list(tools)

    # ---- one tool call ----------------------------------------------------------
    def call(self, tool: str, arguments: dict | None = None) -> t.Any:
        """Run one tool as the MCP mount would (T18).

        :raises ToolRefused: the agent reads this text instead of an answer.
        :raises ResponseLost: the call took effect and its answer was dropped.
        """
        args = dict(arguments or {})
        try:
            answer = self._answer(tool, args)
        finally:
            self._raise_sink_failure()
        request_id = args.get("request_id")
        if isinstance(request_id, str) and request_id:
            self._answers[request_id] = answer
        return answer

    def _before_call(self, tool: str, arguments: dict) -> None:
        """Refuse a call a fault holds, on whatever surface it arrived (T4).

        A call repeating a request id an answer is held for is not refused:
        it took effect before the fault was armed, and repeating it signs
        nothing new.
        """
        held = self._faults.refusal(tool)
        if held is None or self._replays(arguments):
            return
        text, rule = held
        if rule is not None:
            self._activity.record("refusal", rule=rule, tool=tool)
        raise ToolRefused(text)

    def _replays(self, args: dict) -> bool:
        """Whether this call repeats a request id an answer is held for."""
        request_id = args.get("request_id")
        return isinstance(request_id, str) and request_id in self._answers

    def _answer(self, tool: str, args: dict) -> t.Any:
        """Return the tool's own answer, with its refusal read as a refusal."""
        try:
            return self._loop.run(self.mcp.answer(tool, args))
        except ToolError as e:
            raise ToolRefused(str(e)) from e

    def _record(self, record: dict) -> None:
        """Hand one record to the sink, keeping its failure for the call to raise."""
        try:
            self._given.sink(record)
        except Exception as e:  # pylint: disable=broad-exception-caught
            # not raised here: Connect's own boundary would read it as the
            # tool failing, and a caller that cannot keep a record must see
            # its own error instead
            self._sink_failed = self._sink_failed or e

    def _raise_sink_failure(self) -> None:
        """Raise what the sink raised during this call, once."""
        failed, self._sink_failed = self._sink_failed, None
        if failed is not None:
            raise failed

    def _after_call(self, tool: str, arguments: dict) -> None:
        """Drop this answer when the lost-response fault takes the call (T4)."""
        if self._faults.drops(tool, arguments):
            self._activity.record(
                "response_dropped", tool=tool, request_id=arguments.get("request_id")
            )
            raise ResponseLost()

    def stop(self) -> None:
        """Release the store, the queue and every thread the app holds (T23)."""
        if self._stopped:
            return
        self._stopped = True
        self._cards.close()
        self.server.state.completions.close()
        self._mech.queue.close()
        self._loop.close()
        shutil.rmtree(self._store, ignore_errors=True)


async def _lost_response(request: Request, exc: Exception) -> JSONResponse:
    """Answer a dropped response as every transport answers it."""
    del request, exc
    return JSONResponse({"detail": LOST_RESPONSE}, status_code=LOST_RESPONSE_STATUS)


def _protected(settings: Settings) -> settings_store.Protected:
    """Return the guardrail state these settings name, validating both halves.

    :raises ValueError: on a mode Connect does not have, or an address that is
        not one; a trial reads it as it builds rather than at its first send.
    """
    return settings_store.Protected.from_raw(
        {
            "mode": (
                settings_store.MODE_RESTRICTED
                if settings.mode == WHITELIST_MODE
                else settings.mode
            ),
            "whitelist": {
                name: list(addresses) for name, addresses in settings.whitelist.items()
            },
        }
    )


def _mech_service(  # pylint: disable=too-many-arguments
    backend: MechBackend | None,
    signer: Signer,
    config: AppConfig,
    activity: ActivityLog,
    guard: Guard,
) -> MechService:
    """Return the mech surface: the script's, or the real marketplace's."""
    if backend is None:
        return MechService(signer, config, activity, guard)
    return ScriptedMechs(signer, config, activity, guard, backend=backend)


def _config(given: _Given, store: Path) -> AppConfig:
    """Return the app config one build's chains make: no ledger config is read."""
    return AppConfig(
        chains={
            spec.name: ChainConfig(
                rpc_url=spec.rpc_url,
                safe_address=prefixed_address(spec.safe),
                info=spec.info(),
                published_rpc_url=spec.published_rpc_url,
                transport=spec.transport,
            )
            for spec in given.chains
        },
        store_path=store,
    )


def build(  # pylint: disable=too-many-arguments,too-many-locals
    chains: t.Sequence[ChainSpec],
    *,
    account: LocalAccount | None = None,
    impersonate: str | None = None,
    sink: t.Callable[[dict], None] = _no_records,
    faults: Faults = NO_FAULTS,
    settings: Settings = UNRESTRICTED,
    intent_gate: bool = True,
    mech: MechBackend | None = None,
    tool_descriptions: t.Mapping[str, str] = MappingProxyType({}),
    extra_tools: t.Sequence[ExtraTool] = (),
    abis: t.Mapping[str, list] = MappingProxyType({}),
    signatures: t.Mapping[str, str] = MappingProxyType({}),
    abi_notes: t.Mapping[str, str] = MappingProxyType({}),
    on_send: t.Callable[[str], None] | None = None,
    before_send: t.Callable[[], None] | None = None,
    on_tools_list: t.Callable[[list[ToolSpec]], None] | None = None,
) -> ConnectApp:
    """Build Connect's server in process, at the test-interface positions (T11).

    `chains` is the chain table (T1), `account` or `impersonate` the sender
    (T2), `sink` what every record reaches (T3), `faults` what is armed (T4),
    `settings` the guardrail state (T5), `intent_gate` whether the gate holds
    a call to its intent (T6), `mech` the scripted marketplace (T7),
    `tool_descriptions` and `extra_tools` the
    published listing (T8), `abis`, `signatures` and `abi_notes` the read
    tables (T8, T9), and `on_send`, `before_send` and `on_tools_list` the
    hooks a caller checks the run against (T10, T14).
    """
    # before a store, a thread or a queue exists, so a trial that names an
    # unusable mode or address leaves nothing behind
    _protected(settings)
    return ConnectApp(
        _Given(
            chains=tuple(chains),
            account=account,
            impersonate=impersonate,
            sink=sink,
            faults=faults,
            settings=settings,
            intent_gate=intent_gate,
            mech=mech,
            tool_descriptions=tool_descriptions,
            extra_tools=tuple(extra_tools),
            abis=abis,
            signatures=signatures,
            abi_notes=abi_notes,
            on_send=on_send,
            before_send=before_send,
            on_tools_list=on_tools_list,
        )
    )
