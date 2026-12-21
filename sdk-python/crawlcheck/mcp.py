"""Preflight as an MCP client extension (https://crawlcheck.io/spec/mcp-preflight). Reference middleware for the MCP
Python SDK: the check runs in the protocol path, before `initialize` reaches a server and before every `tools/call`.

    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client
    from crawlcheck import CrawlCheck
    from crawlcheck.mcp import McpPreflight, with_preflight

    cc = CrawlCheck()
    pf = McpPreflight(cc, confirm=ask_the_user)
    await pf.before_connect(url)          # McpPreflightRefused here, before any transport is opened, when the host's
                                          # "connect" decision is block, unsupported, unverifiable, or unconfirmed
    async with streamable_http_client(url) as (read, write):
        async with with_preflight(ClientSession(read, write), cc, server_url=url, preflight=pf) as s:
            await s.initialize()          # not decided twice; with lock= the listed tools are checked here
            await s.call_tool("search")   # refused before tools/call when the tool is outside the lock or unconfirmed

(A refusal raised inside the transport's context arrives wrapped in an ExceptionGroup; catch it with
`except* McpPreflightRefused`, or decide first as above.)

connect:    the server host is decided with action "connect" (template safe_mcp_tool). With lock=, the tools listed after
            initialize must match the approved lockfile or the session is refused. tools/call: the connect receipt must
            be unexpired (else the host is decided again); a tool outside the lockfile is refused; with confirm_destructive,
            a tool annotated destructive asks confirm(). Nothing here calls a tool or reads arguments; a refused request is
            never sent."""
import asyncio
import inspect
import time
from datetime import datetime
from urllib.parse import urlparse

from .client import normalize_domain
from .lock import check_lock
from .continuity import continuity_check, continuity_failure, continuity_class_of, verify_lock_baseline, baseline_refusal

_MAX_TOOL_PAGES = 1000   # the most tools/list pages read before the list is called incomplete (tool_list_truncated)


class McpPreflightRefused(Exception):
    def __init__(self, stage, why, receipt=None, lock=None):
        Exception.__init__(self, "MCP preflight refused %s: %s" % (stage, why))
        self.stage, self.why, self.receipt, self.lock = stage, why, receipt, lock


def _host(url):
    try:
        return normalize_domain(urlparse(url).hostname or "")
    except Exception:
        return ""


def _ts(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except (ValueError, TypeError):
        return None


def _destructive(ann):
    if not isinstance(ann, dict):
        return False
    return ann.get("destructiveHint") is True or (ann.get("readOnlyHint") is False and ann.get("openWorldHint") is True)


async def _maybe_await(v):
    return await v if inspect.isawaitable(v) else v


class McpPreflight:
    """The hooks, for any client stack: before_connect(url), after_connect(tools), before_tool_call(name, annotations)."""

    def __init__(self, cc, template="safe_mcp_tool", policy=None, agent=None, confirm=None, allow_warn=False, lock=None,
                 confirm_destructive=False, max_age_s=None, local="allow", tool_receipts="write", scopes=None, continuity=None,
                 operator_keys=None, key_policy=None, published_kids=None, trusted_kids=None, require_signed_baseline=None):
        self.cc, self.template, self.policy, self.agent = cc, template, policy, agent
        self.confirm, self.allow_warn, self.lock, self.confirm_destructive = confirm, allow_warn, lock, confirm_destructive
        self.max_age_s, self.local = max_age_s, local
        self.tool_receipts, self.scopes = tool_receipts, scopes   # 1.4.0: per-call receipts ("write" | "all" | "none")
        self.url = self.host = self.receipt = self.lock_check = self.approved = None
        self.decided_at = 0.0
        # 1.12.0 continuity: {"mode": observe|review|enforce, "policy", "exceptions", "on_record"}. Every check leaves a
        # crawlcheck-continuity-record in self.records (and goes to on_record); paused tools wait for confirm().
        self.co = continuity
        self._acc = None
        self.records, self.continuity, self.paused_tools = [], None, None
        # 1.14.0 signed baseline: the lockfile's signature is checked once, here, before anything is compared against it.
        # Options in continuity={...} or as keyword arguments: operator_keys, key_policy, published_kids, trusted_kids,
        # require_signed_baseline. A bad or forged signature (or an unsigned lockfile when one is required) raises
        # McpPreflightRefused now, outside observe; observe records baseline_untrusted and goes on.
        self.baseline, self._base = None, lock
        if lock is not None:
            c = self.co or {}
            pick = lambda k, v: c.get(k) if c.get(k) is not None else v   # noqa: E731
            okeys = pick("operator_keys", operator_keys)
            try:
                b = verify_lock_baseline(lock, operator_keys=okeys, key_policy=pick("key_policy", key_policy),
                                         published_kids=pick("published_kids", published_kids), trusted_kids=pick("trusted_kids", trusted_kids))
            except Exception as e:  # noqa: BLE001
                b = {"trust": "invalid", "signer": None, "kid": None, "why": "the baseline could not be checked: %s" % e, "parts_used": False, "lock": lock}
            self._base = b.get("lock") or lock
            self.baseline = {k: b[k] for k in ("trust", "signer", "kid", "why", "parts_used")}
            req = pick("require_signed_baseline", require_signed_baseline)
            bad = baseline_refusal(b, req if req is not None else bool(okeys))
            if bad and self.co:
                from .continuity_gate import _run_sync
                o = self._co()
                rec = _run_sync(self._keep(continuity_failure("baseline_untrusted", mode=o["mode"], policy=o["policy"], exceptions=o["exceptions"], server=None, detail=str(bad)[:300])))
                if rec["outcome"] != "proceed":
                    raise McpPreflightRefused("connect", "; ".join(rec["why"]) + ": " + bad, None, rec)
            elif bad:
                raise McpPreflightRefused("connect", "the approved lockfile is not trusted: " + bad)

    async def _keep(self, rec):
        self.continuity = rec
        self.records = (self.records + [rec])[-50:]
        cb = (self.co or {}).get("on_record")
        if cb:
            try:
                await _maybe_await(cb(rec))
            except Exception:  # noqa: BLE001 - a logging hook never changes the outcome
                pass
        return rec

    def _co(self, **kw):
        c = self.co or {}
        return dict({"mode": c.get("mode", "enforce"), "policy": c.get("policy"), "exceptions": c.get("exceptions"), "server": self.url}, **kw)

    def _fresh(self):
        if not self.receipt:
            return False
        exp = _ts(self.receipt.get("expires_at"))
        if exp is not None and time.time() > exp:
            return False
        if self.max_age_s and time.time() - self.decided_at > self.max_age_s:
            return False
        return True

    async def _decide(self, host):
        url = self.url
        self.receipt = None
        receipt = await self._check_connect(host)
        if self.url != url:
            raise McpPreflightRefused("connect", "the server URL changed during preflight")
        # A refusal may include a valid-looking receipt. Only a completed gate can cache it.
        self.receipt, self.decided_at = receipt, time.time()
        return receipt

    async def _check_connect(self, host):
        # name the server and, with a lockfile, its approved tools_sha256, so the signed receipt covers that tool state
        scope = None
        if self.url and str(self.url).lower().startswith("https:"):
            scope = {"url": self.url}
            if isinstance(self.lock, dict) and isinstance(self.lock.get("tools_sha256"), str):
                scope["tools_sha256"] = self.lock["tools_sha256"]
        if scope:
            try:
                rc = self.cc.preflight(host, "connect", agent=self.agent, template=self.template, policy=self.policy, mcp=scope)
            except TypeError:   # an older client takes no mcp=; decide on the domain alone
                rc = self.cc.preflight(host, "connect", agent=self.agent, template=self.template, policy=self.policy)
        else:
            rc = self.cc.preflight(host, "connect", agent=self.agent, template=self.template, policy=self.policy)
        if not self.co:
            return await self._judge(rc, host, "connect")
        try:
            return await self._judge(rc, host, "connect")
        except McpPreflightRefused as e:
            acc = (getattr(self.cc, "last_guard", None) or {}).get("acceptance")
            if acc is None and isinstance(rc, dict):
                acc = self._acc
            cls = "decision_refused" if getattr(self, "_stage_kind", None) == "decision" else continuity_class_of(False, rc if isinstance(rc, dict) else None, acc, [e.why])
            o = self._co(detail=str(e.why)[:300] + _receipt_note(rc))
            rec = await self._keep(continuity_failure(cls, mode=o["mode"], policy=o["policy"], exceptions=o["exceptions"], server=o["server"], detail=o["detail"]))
            if rec["outcome"] == "proceed":
                return rc
            if rec["outcome"] == "pause" and self.confirm and bool(await _maybe_await(self.confirm(dict(rc or {}, continuity=rec)))):
                return rc
            raise McpPreflightRefused("connect", "; ".join(rec["why"]), rc, rec)

    async def _judge(self, rc, host, stage, operation=None):
        d = rc.get("decision")
        step = ((rc.get("steps") or [{}])[0] or {}).get("why", "")
        if self.cc.log.get("forks"):
            raise McpPreflightRefused(stage, "the transparency log showed two histories; no answer is trusted", rc)
        from .client import check_decision
        self._stage_kind = "scope"
        from .client import decision_scope
        from .continuity import acceptance_of
        sc = decision_scope(rc, host, "connect", operation=operation)
        ok, why = sc["ok"], sc["why"]
        self._acc = acceptance_of(rc, None, sc)
        if not ok:
            raise McpPreflightRefused(stage, "; ".join(why), rc)
        v = self.cc.verify(rc)
        self._acc = acceptance_of(rc, v, sc, allow_warn=self.allow_warn)
        self._stage_kind = "decision" if v.get("accepted") else "verify"
        if not v.get("accepted"):
            raise McpPreflightRefused(stage, "the decision receipt did not verify" if not v.get("verified") else "the receipt was signed with a key CrawlCheck does not publish", rc)
        if d == "allow" or (d == "warn" and self.allow_warn):
            return rc
        if d == "require_confirmation":
            if self.confirm and bool(await _maybe_await(self.confirm(rc))):
                return rc
            raise McpPreflightRefused(stage, "a human must confirm and none did", rc)
        if d == "warn":
            raise McpPreflightRefused(stage, "warn without allow_warn", rc)
        if d == "unsupported":
            raise McpPreflightRefused(stage, "nothing vouches for a connection to %s (%s)" % (host, step), rc)
        raise McpPreflightRefused(stage, "decision %s (%s)" % (d, step), rc)

    async def before_connect(self, url):
        if not url:
            if self.local == "refuse":
                raise McpPreflightRefused("connect", "a local (stdio) server cannot be resolved and local='refuse'")
            self.url = self.host = self.receipt = None
            return None
        host = _host(url)
        if not host:
            raise McpPreflightRefused("connect", "not a server URL: %s" % url)
        if self.url == url and self._fresh():   # already decided (before the transport was opened): not asked twice
            return self.receipt
        self.url, self.host = url, host
        return await self._decide(host)

    async def after_connect(self, tools, next_cursor=None, list_error=None):
        if self.co and self.lock:   # 1.12.0: classify, apply the operator's policy, keep the record
            o = self._co()
            rec = await self._keep(continuity_check(self._base, tools, mode=o["mode"], policy=o["policy"], exceptions=o["exceptions"], server=o["server"], complete=not next_cursor,
                                                     baseline_trust=(self.baseline or {}).get("trust"), list_error=list_error))
            self.lock_check, self.approved, self.paused_tools = rec, None, set(rec["paused_tools"])
            if rec["outcome"] == "deny":
                raise McpPreflightRefused("connect", "; ".join(rec["why"]), self.receipt, rec)
            if rec["outcome"] in ("pause", "refresh"):
                ok = bool(await _maybe_await(self.confirm(dict(self.receipt or {}, continuity=rec)))) if self.confirm else False
                if not ok:
                    raise McpPreflightRefused("connect", "; ".join(rec["why"]), self.receipt, rec)
                self.paused_tools = set()
            return rec
        if not self.lock:
            self.approved = None
            return None
        if next_cursor:
            raise McpPreflightRefused("connect", "the server's tool list could not be read in full (a further page was not read); nothing is approved on part of a list", self.receipt)
        lc = check_lock(self._base, tools or [])
        self.lock_check = lc
        self.approved = set(t.get("name") for t in self.lock.get("tools", []))
        if lc["decision"] != "connect":
            raise McpPreflightRefused("connect", "the server's tools differ from the approved lockfile (added %d, removed %d, modified %d)"
                                      % (len(lc["added"]), len(lc["removed"]), len(lc["modified"])), self.receipt, lc)
        return lc

    async def before_tool_call(self, name, annotations=None, tool=None):
        if self.host and not self._fresh():
            await self._decide(self.host)
        if self.paused_tools and name in self.paused_tools:   # 1.12.0: a changed or new tool waits for a person
            ok = bool(await _maybe_await(self.confirm(dict(self.receipt or {}, tool=name, continuity=self.continuity)))) if self.confirm else False
            if not ok:
                raise McpPreflightRefused("tools/call", "tool %s changed since it was approved (or is new) and no person re-approved it" % name, self.receipt, self.continuity)
            self.paused_tools.discard(name)
        if self.approved is not None and name not in self.approved:
            raise McpPreflightRefused("tools/call", "tool %s is not in the approved lockfile" % name, self.receipt, self.lock_check)
        if self.confirm_destructive and _destructive(annotations):
            ok = bool(await _maybe_await(self.confirm(dict(self.receipt or {}, tool=name, annotations=annotations)))) if self.confirm else False
            if not ok:
                raise McpPreflightRefused("tools/call", "tool %s is annotated destructive and no human confirmed" % name, self.receipt)
        ro = bool(annotations and annotations.get("readOnlyHint") is True) if isinstance(annotations, dict) else False
        if self.host and (self.tool_receipts == "all" or (self.tool_receipts == "write" and not ro)):   # a receipt for this exact tool call
            from .client import tool_operation
            op = tool_operation(tool, self.scopes) if tool else dict({"tool": str(name)}, **({"scopes": list(self.scopes)} if self.scopes else {}))
            try:
                rc = self.cc.preflight(self.host, "connect", agent=self.agent, template=self.template, policy=self.policy, operation=op)
            except McpPreflightRefused:
                raise
            except Exception as e:  # noqa: BLE001 - fail closed
                raise McpPreflightRefused("tools/call", "no receipt for tool %s: %s" % (name, e))
            await self._judge(rc, self.host, "tools/call", operation=op)
            return rc
        return self.receipt


def _tool_dict(t):
    # 1.13.0: shared with the framework adapters. Before, a real mcp.types.Tool's annotations were dumped with their
    # None keys ({"title": None, "readOnlyHint": True, ...}), which hashes differently from the server's raw JSON, so
    # every annotated tool read as changed against a lockfile built from that JSON.
    from .continuity_gate import tool_dict
    return tool_dict(t)


def _receipt_note(r):
    """1.17.3: why a refused decision was refused, from the receipt: its reason codes and, for a scoped connect, the tool-list
    digest CrawlCheck read against the one the caller approved. Same text as the JS SDK's receiptNote."""
    if not isinstance(r, dict):
        return ""
    parts = []
    rc = r.get("reason_codes")
    if isinstance(rc, list) and rc:
        parts.append("reasons: " + ", ".join(str(x) for x in rc[:8]))
    a = r.get("assessed")
    if isinstance(a, dict):
        if a.get("tools_sha256"):
            t = a.get("tools")
            parts.append("CrawlCheck read " + (str(t) if t is not None else "?") + " tools, tools_sha256 " + str(a["tools_sha256"])[:16]
                         + (" (approved " + str(a["expected_tools_sha256"])[:16] + ")" if a.get("expected_tools_sha256") else "")
                         + (" at " + str(a["observed_at"]) if a.get("observed_at") else ""))
        elif a.get("outcome"):
            parts.append("CrawlCheck could not read the tool list (" + str(a["outcome"]) + ")")
    if r.get("decided_at"):
        parts.append("decided " + str(r["decided_at"]))
    return (" [" + "; ".join(parts)[:400] + "]") if parts else ""


class with_preflight:
    """Wrap an MCP ClientSession (or anything with initialize(), call_tool(name, arguments) and list_tools()): initialize
    and call_tool run the hooks first. Usable as an async context manager exactly like the session it wraps; the hooks
    are at .preflight."""

    def __init__(self, session, cc, server_url=None, preflight=None, list_retry_s=1.0, **opts):
        self._s, self.server_url, self._list_retry_s = session, server_url, list_retry_s
        self.preflight = preflight or McpPreflight(cc, **opts)
        self._tools = {}

    async def __aenter__(self):
        if hasattr(self._s, "__aenter__"):
            await self._s.__aenter__()
        return self

    async def __aexit__(self, *a):
        if hasattr(self._s, "__aexit__"):
            return await self._s.__aexit__(*a)

    async def initialize(self, *a, **k):
        await self.preflight.before_connect(self.server_url)
        r = await self._s.initialize(*a, **k)
        if self.preflight.lock or self.preflight.confirm_destructive or self.preflight.tool_receipts != "none":
            async def read_list():
                tools, bad, cursor, list_error = [], False, None, None
                try:   # 1.15.0: every page (nextCursor followed); a list whose pages could not all be read is marked incomplete
                    seen = set()
                    while True:
                        try:
                            lt = await (self._s.list_tools(cursor=cursor) if cursor else self._s.list_tools())
                        except TypeError:
                            if cursor:   # this session cannot ask for a further page: the list stays incomplete
                                break
                            raise
                        raw = getattr(lt, "tools", None) if not isinstance(lt, dict) else lt.get("tools")
                        cursor = getattr(lt, "nextCursor", None) if not isinstance(lt, dict) else lt.get("nextCursor")
                        if not isinstance(raw, list):
                            bad = True
                        tools.extend(_tool_dict(t) for t in (raw or []))
                        if bad or not cursor or cursor in seen or len(seen) >= _MAX_TOOL_PAGES - 1:
                            break
                        seen.add(cursor)
                except Exception as e:   # 1.17.1: a list_tools that raises is the server not answering, not a list that could not be parsed
                    tools, bad, list_error = [], True, (str(e) or type(e).__name__)[:300]
                return tools, bad, cursor, list_error
            tools, bad, cursor, list_error = await read_list()
            if bad:   # 1.17.2: one retry before classifying; a server mid-deploy often answers the second read with a full (possibly changed) list
                first = list_error or "the tool list could not be parsed"
                await asyncio.sleep(self._list_retry_s or 0)
                tools, bad, cursor, list_error = await read_list()
                if bad and list_error:
                    list_error = list_error + " (also on the first read: " + first[:120] + ")"
            self._tools = {t.get("name"): t for t in tools}
            if self.preflight.lock or self.preflight.confirm_destructive:
                await self.preflight.after_connect(None if (bad and self.preflight.co) else tools, next_cursor=cursor, list_error=list_error)   # a refusal propagates; the caller's context manager closes the session
        return r

    async def call_tool(self, name, arguments=None, *a, **k):
        t = self._tools.get(name) or {}
        await self.preflight.before_tool_call(name, t.get("annotations"), t or None)
        return await self._s.call_tool(name, arguments, *a, **k)

    def __getattr__(self, n):
        return getattr(self._s, n)
