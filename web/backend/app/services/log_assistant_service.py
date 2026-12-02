"""
Log Assistant: semantic search + local-LLM "ask" over log lines already
embedded into OpenSearch by ml/log_assistant_indexer.py. See README's Log
Assistant section for the full architecture.

Two Ollama calls per `ask()`: embed the question with the same embedding
model the indexer used (so the vectors are comparable), then a chat
completion over the retrieved log lines. `semantic_search()` alone only
needs the first, for callers that just want matching log lines without the
extra LLM latency.

NOTE ON TESTING: this file's OpenSearch query shape (k-NN with efficient
filtering, which needs the index's `lucene` engine -- see
opensearch/log_events_index.json) and its Ollama request/response handling
are written against those services' documented APIs, but this project's
dev sandbox couldn't reach opensearch.org or ollama.com to install and
exercise either one live (blocked by the sandbox's own egress proxy, not a
constraint that applies to net-flow itself). Smoke-test both endpoints
after installing OpenSearch/Ollama for real.
"""
import asyncio
import json
import logging
import pathlib
import re
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher

import httpx
from clickhouse_connect.driver.client import Client
from opensearchpy import OpenSearch
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.ch_time import ch_literal
from app.core.config import settings
from app.schemas.log_assistant import AskResponse, ConversationTurn, LogAssistantQuery, LogHit
from app.services import (
    alert_service, anomaly_summary_service, audit_service, device_service, device_silence_service,
    incident_correlation_service, log_search_service, relay_service,
)

log = logging.getLogger("log_assistant_service")

# Same design idea sislogIQ's own README documents (a prompts/ folder next
# to the code, editable without a code change) -- kept as a fallback
# in-code default too, so a missing/misconfigured file degrades to a
# working prompt instead of breaking "Ask" entirely.
_DEFAULT_PROMPT_PATH = pathlib.Path(__file__).resolve().parent.parent / "prompts" / "log_assistant_system.txt"
_FALLBACK_SYSTEM_PROMPT = (
    "You are a network log analysis assistant. Answer the question using ONLY the "
    "log excerpts provided below -- do not assume anything about the network that "
    "isn't shown in them. If the excerpts don't contain enough information to "
    "answer, say so plainly instead of guessing."
)


def _load_system_prompt() -> str:
    path = pathlib.Path(settings.log_assistant_system_prompt_file) if settings.log_assistant_system_prompt_file else _DEFAULT_PROMPT_PATH
    try:
        text = path.read_text(encoding="utf-8").strip()
        return text or _FALLBACK_SYSTEM_PROMPT
    except (OSError, UnicodeDecodeError):
        # OSError: missing file, permissions, is-a-directory. UnicodeDecodeError
        # (a ValueError subclass, NOT an OSError): the file exists and is
        # readable but isn't valid UTF-8 (e.g. saved from a Windows editor
        # in some other encoding) -- read_text() raises this separately, and
        # since this runs at import time, letting it propagate would crash
        # the whole FastAPI app on startup, not just degrade "Ask" the way
        # a missing file does.
        log.warning("Log Assistant system prompt file not found/readable at %s, using built-in default", path)
        return _FALLBACK_SYSTEM_PROMPT


# Read once at process start, same as every other setting here -- edit the
# file and restart syslog-ml-web-api to apply, consistent with how every
# other config change in this project (env vars, systemd overrides) works.
_SYSTEM_PROMPT = _load_system_prompt()


async def _embed(question: str) -> list[float]:
    async with httpx.AsyncClient(timeout=settings.ollama_timeout_seconds) as client:
        response = await client.post(
            f"{settings.ollama_url}/api/embed",
            json={
                "model": settings.ollama_embed_model,
                "input": question,
                # Same reasoning as ollama_chat_num_thread -- a one-off
                # embed call doesn't need many threads, and capping it
                # leaves headroom for whatever else (the indexer's own
                # embed calls, an in-flight chat completion) is running.
                "options": {"num_thread": 2},
            },
        )
        response.raise_for_status()
        return response.json()["embeddings"][0]


def _build_query(vector: list[float], query: LogAssistantQuery) -> dict:
    filters = []
    if query.source_ip:
        filters.append({"term": {"source_ip": query.source_ip}})
    if query.vendor:
        filters.append({"term": {"vendor": query.vendor}})
    if query.start or query.end:
        time_range = {}
        if query.start:
            time_range["gte"] = query.start.isoformat()
        if query.end:
            time_range["lte"] = query.end.isoformat()
        filters.append({"range": {"event_time": time_range}})

    if filters:
        # Confirmed live as a real, reproducible OpenSearch limitation, not
        # a one-off: even with "efficient filtering" (the lucene engine
        # applying a filter during the ANN graph traversal itself, not as a
        # post-filter on the top-k -- the ORIGINAL fix for a device/time
        # filter on a narrow slice of the index coming back empty), the
        # approximate `knn` query clause can STILL silently return ZERO
        # hits for a filter this narrow -- exactly this project's own
        # common case, since "Explain this anomaly" always scopes to one
        # device plus a short window. Confirmed directly: one device's 110
        # real, correctly-embedded documents for its own 25-minute window
        # came back empty through the plain `knn` clause, indistinguishable
        # from a genuine empty result or an indexing-lag gap -- and raising
        # `index.knn.advanced.filtered_exact_search_threshold` well above
        # the candidate count made no difference, meaning that setting
        # isn't honored the same way by this index's `lucene` engine as by
        # the faiss/nmslib engines it's normally documented for. An EXACT
        # k-NN via script_score's `knn_score` function -- real cosine
        # similarity computed only over the already-filtered candidates,
        # with no approximate graph traversal at all -- returned the
        # correct 110 hits immediately against the identical filter,
        # confirmed through this exact hybrid+RRF pipeline. Scoped to the
        # filtered case only: an unfiltered query scans the WHOLE index,
        # where scoring every single document exactly would be far slower
        # than approximate search, and the narrow-subset failure mode this
        # works around doesn't exist in the first place without a filter.
        knn_query: dict = {
            "script_score": {
                "query": {"bool": {"filter": filters}},
                "script": {
                    "source": "knn_score",
                    "lang": "knn",
                    "params": {"field": "embedding", "query_value": vector, "space_type": "cosinesimil"},
                },
            }
        }
    else:
        knn_query = {"knn": {"embedding": {"vector": vector, "k": query.limit}}}

    # Vector search alone is weak on the things network logs are full of and
    # embeddings represent poorly -- exact IPs, hostnames, error codes,
    # session IDs. "172.22.21.165" or "ACSSERVER" typed into the question
    # should find every log line containing it; a keyword match query
    # guarantees that in a way semantic similarity alone doesn't. Filters
    # are duplicated onto this clause too (not shared with the knn clause
    # above) -- a hybrid query fuses two INDEPENDENT result sets, so a
    # filter applied to only one clause would leave the other one
    # unfiltered in the final fused ranking.
    match_query: dict = {"match": {"message": query.question}}
    if filters:
        match_query = {"bool": {"must": [match_query], "filter": filters}}

    # Fused by this index's default search pipeline (RRF -- see
    # opensearch/setup_index.py's _ensure_hybrid_pipeline), not specified
    # per-query here, so both this and semantic_search() get hybrid
    # ranking without either needing to know the pipeline's name.
    return {"size": query.limit, "query": {"hybrid": {"queries": [match_query, knn_query]}}}


def _hit_to_log_hit(hit: dict) -> LogHit:
    source = hit["_source"]
    return LogHit(
        event_time=source["event_time"],
        source_ip=source["source_ip"],
        hostname=source["hostname"],
        vendor=source["vendor"],
        severity=source["severity"],
        program=source["program"],
        predicted_category=source["predicted_category"],
        message=source["message"],
        is_anomaly=source["is_anomaly"],
        anomaly_reasons=source["anomaly_reasons"],
        # A plain filter-only query (see _fetch_window_hits) sorts by
        # event_time, not relevance, so OpenSearch returns `_score: null`
        # -- confirmed directly against the real index. `score` has no
        # ranking meaning there anyway, so 0.0 stands in rather than
        # failing LogHit's `score: float` validation.
        score=hit["_score"] if hit["_score"] is not None else 0.0,
    )


async def semantic_search(os_client: OpenSearch, query: LogAssistantQuery) -> list[LogHit]:
    vector = await _embed(query.question)
    body = _build_query(vector, query)
    result = await asyncio.to_thread(os_client.search, index=settings.opensearch_index, body=body)
    return [_hit_to_log_hit(hit) for hit in result["hits"]["hits"]]


async def _fetch_window_hits(os_client: OpenSearch, query: LogAssistantQuery) -> list[LogHit]:
    """Deterministic, non-ranked fetch of every indexed log line matching
    query's structural filters (source_ip/vendor/event_time range) --
    confirmed live as necessary, not just tidier, for the "explain this
    anomaly" force-resolve below: semantic_search's hybrid query fuses an
    exact filtered k-NN with a BM25 `match` clause on the question's own
    literal text via RRF, and that fusion is sensitive to the question's
    wording even when the filters alone already narrow the candidate set
    to a handful of real documents. Confirmed directly on
    Dist_Holcim_IDU/MKT-NOKNOK[AIN_SAADE]: two differently-worded questions
    about the IDENTICAL device+window (172.20.22.13, 2026-11-13
    18:40-19:05 UTC) returned 3 vs 4 real hits -- one question's wording
    happened to have zero term overlap with one matching document's own
    `message` text ("sntp change time ..."), dropping it from the BM25
    sub-list and tipping the RRF fusion enough to cut it from the final
    top-N entirely. Verified against a direct, unranked OpenSearch filter
    query for that exact source_ip+window: the true count is 4, matching
    neither force-resolve answer reliably since each used a different
    question string. A fixed anomaly window's explanation must be complete
    and stable regardless of question phrasing -- filters alone (no
    ranking, no dependency on question text at all) are enough here, since
    this is only ever called with source_ip+start+end already narrowing
    the result to one device's short window.
    """
    filters = []
    if query.source_ip:
        filters.append({"term": {"source_ip": query.source_ip}})
    if query.vendor:
        filters.append({"term": {"vendor": query.vendor}})
    if query.start or query.end:
        time_range = {}
        if query.start:
            time_range["gte"] = query.start.isoformat()
        if query.end:
            time_range["lte"] = query.end.isoformat()
        filters.append({"range": {"event_time": time_range}})
    body = {"size": query.limit, "sort": [{"event_time": "asc"}], "query": {"bool": {"filter": filters}}}
    result = await asyncio.to_thread(os_client.search, index=settings.opensearch_index, body=body)
    return [_hit_to_log_hit(hit) for hit in result["hits"]["hits"]]


def _raw_data_exists(ch_client, query: LogAssistantQuery) -> tuple[int, int]:
    """Cheap existence check against syslog_ml.events using the same
    structural filters as the OpenSearch query (source_ip/vendor/time
    range), ignoring the free-text question entirely -- ClickHouse does
    exact matching, not semantic search, so this only answers "does
    anything matching these filters exist at all", not "is it relevant".
    That's exactly what's needed to disambiguate an empty OpenSearch
    result: if this comes back > 0, the raw data exists but the Log
    Assistant indexer hasn't embedded it yet (see README's "Log
    Assistant" section on its checkpoint) -- confirmed multiple times in
    real use, where "No related log lines were found" looked identical
    for that case and for a genuinely quiet window.

    Returns (total_count, anomalous_count) -- both needed since under
    settings.indexer_anomalies_only (see its own comment) the indexer only
    EVER embeds is_anomaly=1 rows, so total_count alone can't tell a
    genuinely-not-indexed-yet anomalous row apart from an ordinary,
    non-anomalous one that will never be indexed regardless of how long
    this waits. anomalous_count mirrors exactly the indexer's own
    `_anomaly_clause()` filter.

    Only runs when at least one narrow filter is present (source_ip, or a
    bounded start+end range) -- an unfiltered question with zero
    OpenSearch hits never triggers a full, unbounded table scan just to
    explain the empty result.
    """
    if not query.source_ip and not (query.start and query.end):
        return 0, 0

    conditions = []
    params: dict = {}
    if query.source_ip:
        conditions.append("source_ip = %(source_ip)s")
        params["source_ip"] = query.source_ip
    if query.vendor:
        conditions.append("vendor = %(vendor)s")
        params["vendor"] = query.vendor
    # start/end embedded as literals, not bound as query parameters -- see
    # app/core/ch_time.py.
    if query.start:
        conditions.append(f"event_time >= '{ch_literal(query.start)}'")
    if query.end:
        conditions.append(f"event_time <= '{ch_literal(query.end)}'")

    where = " AND ".join(conditions)
    result = ch_client.query(
        f"SELECT count(), countIf(is_anomaly = 1) FROM syslog_ml.events WHERE {where}", parameters=params,
    )
    total, anomalous = result.result_rows[0]
    return total, anomalous


async def build_coverage_note(ch_client, query: LogAssistantQuery, hits: list[LogHit]) -> str | None:
    if hits:
        return None
    try:
        total_count, anomalous_count = await asyncio.to_thread(_raw_data_exists, ch_client, query)
    except Exception:
        # Best-effort diagnostic only -- a ClickHouse hiccup here must
        # never break the actual search/ask response over a nice-to-have
        # explanation for why it came back empty.
        log.exception("Coverage-note ClickHouse check failed, omitting the note")
        return None
    if total_count == 0:
        return None
    # Confirmed live as a real, actively misleading gap, not just an
    # inaccuracy: under indexer_anomalies_only, the indexer never embeds a
    # non-anomalous row -- so a window's raw total_count (interface up/down
    # chatter included) being nonzero says nothing about whether this
    # window will EVER become searchable. A 30-row window with only 10
    # is_anomaly=1 rows got the identical "haven't been indexed YET"
    # wording a genuinely-about-to-catch-up window would, with nothing to
    # tell a user "most of this will never show up here" apart from
    # "give it a few more minutes".
    if settings.indexer_anomalies_only and anomalous_count == 0:
        return (
            f"{total_count} matching log line(s) exist in ClickHouse for this filter, but none are "
            "flagged anomalous -- this deployment only indexes anomalous events for semantic search "
            "(INDEXER_ANOMALIES_ONLY), so ordinary, non-anomalous messages never appear here "
            "regardless of how long you wait. Check Log Search for the raw data instead."
        )
    searchable_count = anomalous_count if settings.indexer_anomalies_only else total_count
    return (
        f"{searchable_count} matching log line(s) exist in ClickHouse for this filter, but haven't "
        "been indexed for semantic search yet -- check Log Search for the raw data, or see README's "
        "\"Log Assistant\" section on the indexer's checkpoint."
    )


# A syslog `message` field has no length guarantee -- most are short, but a
# device is free to log something huge (a stack trace, a base64/hex dump, a
# verbose multi-line payload) in one line, and nothing upstream of this
# truncates it. Feeding that straight into the prompt, times up to
# query.limit (default 10) hits, can make the prompt far bigger than a
# typical one without any warning -- suspected on net-flow as a real
# contributor to "ask" taking far longer than a raw Ollama call with a
# trivial prompt, though not confirmed (correlated with intermittent
# slowness, not reproduced in isolation). Capping defensively either way:
# an LLM summarizing log lines needs enough of each message to identify it,
# not its entire payload verbatim.
_MAX_MESSAGE_CHARS_IN_PROMPT = 500


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"...[truncated, {len(text)} chars total]"


def _post_chat_sync(url: str, payload: dict, timeout: float) -> dict:
    # Deliberately httpx.Client (sync), not AsyncClient, and run via
    # asyncio.to_thread below -- NOT a style preference. Root-caused on
    # net-flow through direct, repeatable comparison: a raw urllib request
    # and a raw `curl` to this exact endpoint, with this exact payload
    # shape, both completed in seconds; the identical payload sent through
    # httpx.AsyncClient (both against `localhost` and against the literal
    # `127.0.0.1`, ruling out IPv6/dual-stack resolution as the cause)
    # reliably hung until timeout. embed calls elsewhere in this file stay
    # on AsyncClient because they've been reliably fast (sub-second) all
    # session -- this call is the one that waits tens of seconds for a
    # full generated response, which is exactly where the async transport
    # reproduced the hang. Not root-caused deeper than that (a real bug
    # somewhere in httpx/httpcore's async I/O path for a slow-arriving
    # response, on this Python/library version combination, is the leading
    # theory) -- but switching transports is a well-evidenced fix, not a
    # guess: every sync-client test succeeded, every async-client test on
    # this same payload hung.
    with httpx.Client(timeout=timeout) as client:
        response = client.post(url, json=payload)
        response.raise_for_status()
        return response.json()


_NO_HITS_ANSWER = (
    "No related log lines were found in the index for this question/filter -- nothing to "
    "synthesize an answer from, so the local LLM wasn't invoked (it would only produce a "
    "generic non-answer with no real log content to ground it)."
)

# "Ask" used to be pure RAG: embed the question, pull the top-K
# semantically-similar log LINES, stuff them into one prompt, one chat
# call. That architecture structurally cannot answer anything that needs
# counting or comparing across rows -- confirmed in real use on net-flow:
# asked "which device is noisiest this week", it picked three devices out
# of ten retrieved lines whose relevance scores were ~0.015 (indistinguishable
# from noise) and confabulated a plausible-sounding answer with no actual
# count behind it. Replaced with a tool-calling agent: the model gets
# function-calling access to the real aggregate queries this app already
# has (list_devices, search_logs) plus the original semantic_search as one
# tool among others, so "which device is noisiest" now means an actual
# event_count comparison, not a guess from a handful of unrelated lines.
#
# UNTESTED LIVE (same caveat as this file's other Ollama-facing code, see
# the module docstring): tool-calling support for
# OLLAMA_CHAT_MODEL=llama3.2:3b-instruct-q4_K_M via Ollama's /api/chat
# `tools` parameter is written against Ollama's documented API, but this
# sandbox can't reach a live Ollama to exercise it. Smoke-test a real
# question after deploying -- if tool calls never fire (model just answers
# in plain text, ignoring the tools), check Ollama's version supports
# tool-calling for this model.
#
# Confirmed on net-flow: asked to compare one device's event count today
# vs. yesterday, the model called count_events ONCE (a blended ~38-hour
# window matching neither period), then invented a two-way split from that
# single number in its final answer -- despite an explicit instruction not
# to. Prompting alone isn't enough for a 3B model on a genuinely multi-step
# question, so ask() below also enforces this structurally: a
# comparison-phrased question can't get a final answer until at least 2
# real tool calls have happened (see _needs_multiple_data_points), and any
# final answer's count-like numbers are checked against what tools actually
# returned (see _extract_count_claims/_grounded_counts_from_result) --
# an unverifiable number gets a visible caveat instead of being presented
# as fact.
MAX_TOOL_ITERATIONS = 6

# Below this much remaining wall-clock budget (see ask_total_timeout_seconds
# in config.py), don't even start another Ollama call -- a call this starved
# of time can't realistically produce a useful response anyway (num_predict
# alone implies tens of seconds minimum at this hardware's measured decode
# speed, per ollama_num_predict's own comment), so it's better to stop
# cleanly now than let httpx's own timeout cut it off mid-generation with
# nothing to show for the wait.
_MIN_REMAINING_SECONDS_FOR_ANOTHER_CALL = 20.0

_COMPARISON_MARKERS = (
    "compare", " vs ", " vs. ", "versus", "difference between",
    # Trend phrasing ("is traffic increasing this week vs last week") --
    # defense-in-depth for the post-tool-call nudge safety net, alongside
    # _PERIOD_PHRASE_ALIASES' own detection of the two actual periods.
    "trend", "trending", "increasing", "decreasing", "increase", "decrease", "growing", "declining",
)


def _needs_multiple_data_points(question: str) -> bool:
    lowered = question.lower()
    return any(marker in lowered for marker in _COMPARISON_MARKERS)


# Confirmed on net-flow as a real regression: "show me warning-severity logs
# ... today" mentions "today" (so single_period matches) but explicitly
# wants the actual log ROWS, not a count -- the model correctly called
# search_logs (exactly what its own tool description says to use it for),
# and the wrong-tool-redirect guard below wrongly refused it anyway, then
# the force-resolve backstop handed back a COUNT instead of the rows asked
# for. A time phrase alone isn't enough to conclude "this wants
# count_events"; this explicit negative signal is checked first.
_LOG_ROWS_MARKERS = (
    "show me", "show the", "list the", "list all", "display", "which log", "log lines", "the logs", "these logs",
    # Confirmed live: "what are the recent authentication failures" is the
    # identical intent as "show me the recent authentication failures" --
    # wants real matching rows back -- but used none of the markers above.
    # Plural "what are"/"what were" specifically, not singular "what is"/
    # "what's": those already belong to _wants_incidents (a vague status/
    # overview question like "what is happening today"), a different
    # intent this must not collide with.
    "what are", "what were",
    # Proactive coverage, not a reactive live-bug fix (requested directly:
    # cover the realistic phrasing range an audit/network/telecom engineer
    # or NOC/support analyst would actually type) -- every one of these is
    # a full compound phrase, not a bare generic verb, same discipline as
    # every marker list in this file: a bare "pull"/"fetch"/"dump"/"find"
    # alone would be far too easy to collide with an unrelated sentence
    # that happens to contain that verb for a different reason.
    "pull up the logs", "pull the logs", "fetch the logs", "get me the logs", "retrieve the logs",
    "dump the logs", "print the logs", "find the logs", "search the logs", "look up the logs",
    "bring up the logs", "raw logs", "give me the raw",
)


def _wants_log_rows(question: str) -> bool:
    lowered = question.lower()
    return any(marker in lowered for marker in _LOG_ROWS_MARKERS)


# Confirmed live as a real, reproduced gap on net-flow: "give me more
# logs", "more logs", and "50 more logs" -- three separate follow-ups in
# the same conversation, all on an ALREADY-EXPLICIT source_ip+start+end
# window -- each got the IDENTICAL 10-row answer again, because none of
# them match any _LOG_ROWS_MARKERS phrase, so they all fell straight back
# into the single-window explain-anomaly force-resolve below, which
# hardcoded limit=10 on every call regardless of what was asked. There was
# no bug in WHICH rows it fetched (_fetch_window_hits is deterministic and
# unranked -- see its own docstring), only in the fixed cap never
# adjusting to a request for more. Deliberately a SEPARATE marker/function
# from _wants_log_rows, not folded into it: "more logs" names no new
# topic, device, or date of its own -- it only asks for a bigger limit on
# the window already in hand, which _wants_log_rows' own callers (the
# concept-listing/ranking/count force-resolves) have no use for at all.
_MORE_LOGS_RE = re.compile(r"\b(\d{1,4})?\s*more\s+logs?\b", re.IGNORECASE)
# Confirmed live as a second, immediate regression right after the above:
# "more logs" correctly expanded to 50, but the VERY NEXT turn, a bare
# "more" (no "log(s)" at all -- the natural way to keep asking for the
# same thing again), silently reset back to limit=10. Anchored to the
# WHOLE question (^...$), not a plain substring check, so this never
# fires on "more" appearing inside a real, different, longer question
# ("tell me more about wireless disconnections" must NOT be swept up here
# -- that names a real topic of its own, a job for the concept-discovery
# machinery instead, not a "show me more rows" request).
# Proactive coverage added alongside the above (requested directly, not a
# reactive live-bug fix): a handful of other natural, whole-question
# "keep showing me more" continuations a NOC/support analyst would type.
# Still anchored to the WHOLE question, same reasoning as above.
_BARE_MORE_RE = re.compile(
    r"^(?:(?:give|show) me\s+)?(?:even\s+)?more(?:\s+please)?[.!?]*$"
    r"|^(?:keep going|continue|load more|show more|full list|complete list|don'?t truncate)[.!?]*$",
    re.IGNORECASE,
)
# Default when no explicit number is given ("more logs"/"give me more
# logs" alone) -- capped at _MORE_LOGS_MAX_ROWS regardless of how large a
# number is asked for ("500 more logs"). _MORE_LOGS_MAX_ROWS is NOT a
# readability cap like _LISTING_CONCEPT_MAX_ROWS elsewhere in this file --
# it's LogAssistantQuery.limit's own hard schema ceiling (`le=50`, see
# schemas/log_assistant.py): this value is fed straight into a
# LogAssistantQuery construction below, so anything above 50 would raise
# a validation error instead of silently clamping, crashing the request
# rather than just capping the result size.
_MORE_LOGS_DEFAULT_LIMIT = 50
_MORE_LOGS_MAX_ROWS = 50


def _wants_more_logs(question: str) -> int | None:
    """The limit to re-fetch the SAME already-explicit window with, or
    None if this question doesn't ask for more rows at all. Returns a
    bigger limit, not an offset/"next page" -- this file is fully
    stateless (only question/answer TEXT survives between turns, see
    ConversationTurn's own docstring), so there's no reliable way to know
    exactly which specific rows a previous turn already showed; asking
    for MORE rows total (which necessarily still includes whichever ones
    were already shown, now alongside any others) is the only grounded,
    deterministic answer available without inventing state this backend
    doesn't keep."""
    lowered = question.strip().lower()
    match = _MORE_LOGS_RE.search(lowered)
    if match:
        raw = match.group(1)
        n = int(raw) if raw else _MORE_LOGS_DEFAULT_LIMIT
        return min(n, _MORE_LOGS_MAX_ROWS)
    if _BARE_MORE_RE.match(lowered):
        return _MORE_LOGS_DEFAULT_LIMIT
    return None


# A second, separate regression found right after fixing the first one:
# excluding "show me"-style questions wasn't enough, because the real
# problem is the inverse of what that fix assumed. "what's going on with
# authentication failures this week" mentions "this week" (single_period
# matches) but is a genuinely topical/content question for semantic_search
# -- not a "show me the rows" request either, so _wants_log_rows didn't
# exclude it. The model correctly called semantic_search; the wrong-tool
# redirect refused it anyway; the force-resolve backstop then fell back to
# a LEFTOVER device hostname from conversation history (from an unrelated
# earlier question in the same thread) and force-computed THAT device's
# "this week" event count -- a real number, but with nothing to do with
# "authentication failures" -- and the final answer stated it as if it
# were the answer. A negative exclusion list for "doesn't want a count" was
# never going to cover every way of asking a non-counting question.
# Flipped to requiring a POSITIVE signal instead: explicit counting
# language, a comparison (needs_multiple), or the question being
# genuinely bare (no topical content of its own beyond the time phrase --
# see _is_bare_followup) -- a bare follow-up is presumed to inherit
# whatever intent the conversation already had, since there's nothing else
# in it to go on; a longer, topical question that merely mentions a period
# is not bare and must not be forced toward count_events just because of
# that mention.
_COUNT_INTENT_MARKERS = (
    "how many", "how much", "count of", "number of", "total of", "total number",
    # Proactive coverage (requested directly, not a reactive live-bug fix):
    # the realistic phrasing range an audit/network/telecom engineer or
    # NOC/support analyst would type for the identical counting intent.
    "sum of", "tally of", "frequency of", "occurrences of", "instances of",
    "give me a count", "what's the total", "how often", "how frequently",
)


def _wants_count(question: str) -> bool:
    lowered = question.lower()
    return any(marker in lowered for marker in _COUNT_INTENT_MARKERS)


def _is_bare_followup(question: str) -> bool:
    words = re.findall(r"[a-z']+", question.lower())
    return len(words) <= 5


# Confirmed as a real, reproduced bug on net-flow: asked "give me the top
# device with ethernet flapping" and, in a follow-up, "...with wireless
# disconnections", the model ignored the system prompt's explicit
# instruction to use anomaly_summary's `reason` parameter for this exact
# question shape and called list_devices with a hostname carried over from
# conversation history instead -- twice, producing an answer with nothing
# to do with the actual question both times (the second with NO tool call
# at all, just restating the first answer). Prompting alone wasn't enough,
# the same lesson already drawn for count/period questions (see
# enforce_count_tool above) -- so this question shape gets the same
# treatment: detected deterministically and the correct tool forced,
# instead of trusted to the model's own tool choice.
_RANKING_MARKERS = (
    "most", "top", "which device", "which vendor", "highest", "worst",
    # Confirmed live on net-flow: "more devices with wireless disconnection"
    # fell through to the old single-window explain-anomaly path (re-explaining
    # the SAME device/window from history) instead of the general concept-ranking
    # machinery below, because "more device(s)" wasn't recognized as a ranking
    # marker even though the question names its own topic ("wireless
    # disconnection") -- unlike "other devices", which has no topic of its own
    # and needs the separate previous-answer-based mechanism instead.
    "more device", "more vendor",
    # Proactive coverage (requested directly, not a reactive live-bug fix):
    # the realistic phrasing range an audit/network/telecom engineer or
    # NOC/support analyst would type for the identical ranking intent.
    # Full compound phrases, not bare generic words ("biggest"/"leading"/
    # "main" alone would be far too easy to collide with an unrelated
    # sentence) -- same discipline as every marker list in this file.
    # Deliberately NOT "busiest"/"noisiest" here: those already correctly
    # resolve via list_devices (a different, existing tool), not the
    # concept-ranking machinery this marker set gates.
    "biggest offender", "leading cause of", "main contributor", "primary source of",
    "heaviest talker", "rank the devices", "sort the devices by", "order the devices by",
)


def _wants_ranking(question: str) -> bool:
    lowered = question.lower()
    return any(marker in lowered for marker in _RANKING_MARKERS)


# Confirmed live as a real gap in the fully-deterministic explain-anomaly
# force-resolve below: "break down this device's anomalies by program"
# has source_ip+start+end set (same as any "Explain this anomaly" link)
# but isn't actually an open-ended explain question at all -- it's
# explicitly asking for the grouped-count breakdown aggregate_events
# exists for (see that tool's own description, which uses this exact
# phrasing as its example), not a description of what's in the raw log
# content. Phrased the same way that tool's own docs are, so a question
# using this wording is confidently NOT the explain-anomaly shape.
_BREAKDOWN_MARKERS = ("break down", "breakdown", "broken down", "split of")


def _wants_breakdown(question: str) -> bool:
    lowered = question.lower()
    return any(marker in lowered for marker in _BREAKDOWN_MARKERS)


# Confirmed live, twice in the same conversation, as a real gap: "give me
# the other devices with the same behavior" and "other devices" (a
# follow-up to an "Explain this anomaly" question) both have
# source_ip+start+end still set from the UI's own link, aren't ranking/
# count/log-rows/incidents/breakdown-shaped, and so fell straight into
# the fully-deterministic single-window explain-anomaly force-resolve
# below -- which ignores the question's own text BY DESIGN (that's the
# whole point of making it deterministic) and so just kept re-explaining
# the SAME device/window instead of searching for others. Needs its own
# marker set and its own force-resolve (see _dominant_reason_from_answer
# and the "other devices" block in ask()) rather than just an exclusion,
# since answering this well requires NEW machinery this file didn't have
# yet: recovering the anomaly reason being asked about from a previous
# ANSWER's text, never done before (every other inheritance case in this
# file -- see _detect_anomaly_reason, _unresolved_ranking_concept --
# only ever looks at a previous QUESTION's text).
_OTHER_DEVICES_MARKERS = (
    "other device", "other devices", "similar device", "similar devices",
    "same behavior", "same behaviour", "same issue", "same problem", "elsewhere",
    # Confirmed live as a real, reproduced gap: "same log but different
    # devices" -- a natural enough phrasing of the identical intent as
    # "other devices with the same behavior" (same event, different
    # device), just built from "different" instead of "other"/"similar" --
    # matched none of the markers above, so it fell through every
    # deterministic path (including _unresolved_ranking_concept's own
    # bare-follow-up inheritance, which _extract_concept's non-empty
    # "different" blocked, same failure mode _GENERIC_QUESTION_WORDS'
    # own "same"/"before" fix closed elsewhere) all the way down to the
    # single-window explain-anomaly force-resolve, re-explaining the exact
    # same original anomaly window again.
    "different device", "different devices",
    # Proactive coverage (requested directly, not a reactive live-bug fix):
    # the realistic phrasing range an audit/network/telecom engineer or
    # NOC/support analyst would type for the identical "is this isolated
    # or widespread" intent.
    "other sites", "other links", "any other site", "any other link",
    "across the network", "network-wide", "fleet-wide", "anywhere else",
    "is this isolated", "isolated incident", "widespread", "recurring elsewhere",
    "same pattern elsewhere",
)


def _wants_other_devices(question: str) -> bool:
    lowered = question.lower()
    return any(marker in lowered for marker in _OTHER_DEVICES_MARKERS)


# Matches the two (and only two) places in this file that ever name a
# real anomaly_reason value inside an answer's own text:
#   - _semantic_search_hits_plain_answer: "<N>x [...] ... (flagged: a, b)",
#     one clause per predicted_category group, possibly several per answer.
#   - _anomaly_summary_plain_answer: "anomaly_reason='<reason>'", exactly
#     one, no per-clause count to weigh it by.
# Anchored on the literal "(flagged: " / "anomaly_reason='" text, not on
# surrounding structure (category name, severity, example message) --
# confirmed necessary: an example log message quoted earlier in the same
# clause can itself contain a literal "(", e.g. "ether1 link up (speed
# 100M, full duplex)" (seen live this session), which would break a
# regex that tried to bound the match between the count prefix and the
# flagged clause.
# Matches both the OLD inline "(flagged: reason)" shape AND the current
# "Flagged as: reason" shape _semantic_search_hits_plain_answer/
# _log_listing_plain_answer now write (see their own readability rework) --
# confirmed live as a real regression: that rework changed the literal
# text this regex anchored on without updating this regex too, which
# silently broke _dominant_reason_from_answer for every answer generated
# after it, in turn silently breaking the "other devices"/"different
# devices" follow-up mechanism built on top of it (it just fell through to
# the normal loop with no error, since this function only ever returns
# None on no match -- there was no exception to surface the break). The
# capture group itself doesn't need to care about a trailing ")": [a-z_]+
# already stops there on its own.
_FLAGGED_CLAUSE_RE = re.compile(r"(?i:flagged(?:\s+as)?):\s*([a-z_]+(?:\s*,\s*[a-z_]+)*)")
_ANOMALY_REASON_EQ_RE = re.compile(r"anomaly_reason='([a-z_]+)'")


def _dominant_reason_from_answer(answer: str) -> str | None:
    """Recovers the anomaly_reason a previous turn's answer was actually
    about, from its plain-text answer string -- this backend is fully
    stateless (see ConversationTurn's own docstring: only question/answer
    TEXT survives between turns, nothing structured like sources or
    anomaly_reasons), so parsing the answer's own text is the only way
    "the same behavior" in a follow-up question can ever be resolved.
    When more than one distinct reason is cited (confirmed real, not
    hypothetical: a single explain-anomaly answer can cite e.g. both
    unusual_template_mix AND unusual_transition across different
    category groups), picks whichever reason is cited the most times
    across all clauses -- a reasonable proxy for "the dominant behavior"
    without needing to also parse and weigh each clause's own event
    count, which the "(flagged: ...)" anchoring above already has to
    stay robust against arbitrary characters in a quoted example message."""
    counts: Counter[str] = Counter()
    for clause in _FLAGGED_CLAUSE_RE.findall(answer):
        for reason in clause.split(","):
            reason = reason.strip()
            if reason and reason != "none":
                counts[reason] += 1
    if counts:
        return counts.most_common(1)[0][0]
    match = _ANOMALY_REASON_EQ_RE.search(answer)
    return match.group(1) if match else None


def _other_devices_plain_answer(reason: str, rows: list[dict], excluded_label: str) -> str:
    if not rows:
        return (
            f"No OTHER devices (besides {excluded_label}) have ever been flagged for "
            f"anomaly_reason='{reason}' (cumulative, all-time)."
        )
    breakdown = "; ".join(f"{r['hostname']}: {r['event_count']}" for r in rows)
    top = rows[0]
    return (
        f"Besides {excluded_label}, the device most flagged for anomaly_reason='{reason}' "
        f"(cumulative, all-time) is {top['hostname']}, with {top['event_count']} events. "
        f"Full breakdown (busiest first): {breakdown}."
    )


# Confirmed as a real, reproduced bug on net-flow: "top n devices with
# wireless disconnections vendor mikrotik and mimosa" explicitly asks for
# a per-DEVICE ranking ("devices"), but a bare "vendor" IN question was
# the entire check before this fix -- "vendor" here names a FILTER clause
# ("vendor mikrotik and mimosa"), not a request to group by vendor at
# all, and a naive substring check can't tell the two apart. The answer
# wrongly grouped by vendor instead of device, and showed only a single
# vendor entry instead of the per-device breakdown actually asked for.
#
# An explicit "device"/"devices" mention is treated as a stronger,
# unambiguous signal than a bare "vendor" substring: a question naming
# BOTH is overwhelmingly more likely to mean "devices, filtered/scoped by
# a named vendor" than "group by vendor" -- the genuine group-by-vendor
# phrasing is covered by _VENDOR_GROUPING_MARKERS below regardless of
# whether "device" also incidentally appears, so this doesn't trade one
# false positive for another.
_VENDOR_GROUPING_MARKERS = (
    "which vendor", "top vendor", "per vendor", "each vendor",
    "busiest vendor", "vendor has the most", "vendor with the most",
)


def _wants_vendor_grouping(question: str) -> bool:
    lowered = question.lower()
    if any(marker in lowered for marker in _VENDOR_GROUPING_MARKERS):
        return True
    if "device" in lowered:
        return False
    return "vendor" in lowered


def _detect_anomaly_reason(question: str, history: list["ConversationTurn"] | None = None) -> str | None:
    """Resolves a 'which device/vendor has the most <anomaly type>' question
    to a real anomaly_reason category, or None if this isn't that kind of
    question. Gated on ranking language (top/most/which device/which
    vendor) on top of _resolve_anomaly_reason's own word-overlap/synonym
    matching -- a plain 'which device is busiest' (no anomaly type
    mentioned at all) correctly resolves to nothing here and is left alone
    for list_devices, which is the right tool for that question.

    Also recognizes a bare follow-up that corrects/refines the anomaly type
    of the immediately preceding turn (e.g. "wireless not ethernet" right
    after "...with ethernet flapping") -- confirmed live on net-flow as a
    real gap: such a correction doesn't repeat ranking language itself, so
    without this it fell straight through to the old, unprotected bare-
    followup path (_primary_identifier_from_last_turn), which assumes the
    carried-over entity is a DEVICE and just re-ran list_devices for
    whichever device the PREVIOUS turn's reason had resolved to -- a real,
    executable call, but one that answers "how many total events for that
    device" instead of "which device has the most <the corrected reason>".
    Only looks at the immediately preceding turn, same "last turn only, not
    the whole thread" scoping as _primary_identifier_from_last_turn, and
    prefers whatever the CURRENT bare text itself resolves to (a correction
    usually names a new value) over blindly reusing the previous reason."""
    if _wants_ranking(question):
        resolved, _note = _resolve_anomaly_reason(question)
        if resolved:
            return resolved
    if (
        history and _is_bare_followup(question)
        and not _is_wireless_specific(question)
        and not _needs_multiple_data_points(question)
        and _detect_anomaly_reason(history[-1].question) is not None
    ):
        # The wireless-specific exclusion applies here too: inheriting the
        # PREVIOUS turn's resolved reason is only reasonable when the
        # current bare text adds no new information of its own (e.g. "and
        # yesterday?") -- but "wireless not ethernet" very much DOES add
        # new information (it's naming a different, wireless-specific link
        # the previous reason's real detector doesn't cover at all -- see
        # _resolve_anomaly_reason's own wireless exclusion), so inheriting
        # the old reason here would be exactly the same mistake in a
        # different shape. Falls through to None instead, same as a fresh
        # wireless-specific question -- the general agent loop (now able to
        # fuzzy-resolve `program` for a question like this) is a better fit
        # than a fixed anomaly category that doesn't cover it.
        #
        # The comparison exclusion (_needs_multiple_data_points) is the same
        # idea for a different kind of new information: confirmed live,
        # "compare yesterday and today" right after "...with ethernet
        # flapping" inherited interface_flapping (it's bare and not
        # wireless-specific) and answered with the SAME all-time cumulative
        # number as before, silently ignoring the comparison entirely --
        # anomaly_summary has no time-scoping at all, so it can never
        # actually honor a comparison request regardless of which reason is
        # in play. A question that clearly wants two data points compared
        # is adding new information just as much as a correction does, so
        # it's excluded here the same way, left for the general loop.
        resolved, _note = _resolve_anomaly_reason(question)
        return resolved or _detect_anomaly_reason(history[-1].question)
    return None


def _anomaly_summary_ranked_rows(result: dict) -> tuple[str | None, list[dict]]:
    key = next((k for k in ("devices_ranked_by_reason_count", "vendors_ranked_by_reason_count") if k in result), None)
    return key, (result.get(key, []) if key else [])


def _anomaly_summary_plain_answer(result: dict) -> str:
    """Builds the final answer directly from a resolved anomaly_summary
    result, bypassing any further model call entirely -- no restate
    instruction asking the model to phrase it, however simple.

    An earlier version of this fix (since replaced) handed the model a
    'state this exactly, don't call again' instruction instead, the same
    pattern count_events's deterministic overrides use. That still wasn't
    enough: on a normal (not force-resolved) anomaly_summary call, the
    model called the right tool with the right reason, got the real top
    entry (74,933 events) handed back, and the final answer still stated a
    DIFFERENT, stale number from an earlier turn's history instead of the
    one it was just given -- the existing count-claim grounding check
    caught the mismatch, but only after the fact. Simplifying the
    instruction to a single pre-extracted sentence didn't fully fix it
    either: in a live sequence right after that change, the model still
    took a FURTHER ~3 minutes to respond to the simplified instruction, and
    that response was yet another (correctly refused) tool call rather than
    the requested restatement -- pushing the whole request past the UI's
    timeout. Every extra round-trip to this CPU-only model costs tens of
    seconds to minutes (confirmed repeatedly on the same live question:
    14:49:16 -> 14:50:06 -> 14:53:04). Once the real answer is already
    known with certainty, asking the model to merely restate it in English
    adds no information and is pure latency/reliability risk -- so this
    skips that step entirely instead of hoping a better-worded instruction
    lands before the client gives up waiting."""
    key, rows = _anomaly_summary_ranked_rows(result)
    reason = result.get("reason", "this anomaly type")
    if not rows:
        return f"No devices/vendors have any anomalies for reason '{reason}'."
    top = rows[0]
    label = top.get("hostname") or top.get("vendor")
    count = top.get("event_count")
    is_vendor = key == "vendors_ranked_by_reason_count"
    kind = "vendor" if is_vendor else "device"
    # Same "top 10" breakdown treatment as _concept_ranking_plain_answer --
    # confirmed live as a real inconsistency: identical phrasing ("top 10
    # devices with X") returned a full 10-entry breakdown when X resolved
    # to a general concept, but only the single top entry when X resolved
    # to one of the 8 fixed anomaly categories (e.g. "ethernet flapping").
    # rows already reflects whatever limit the tool call itself used.
    breakdown = "; ".join(f"{(r.get('vendor') if is_vendor else r.get('hostname'))}: {r.get('event_count')}" for r in rows)
    return (
        f"The top {kind} for anomaly_reason='{reason}' is {label}, with {count} events (cumulative, all-time). "
        f"Full breakdown by {kind} (busiest first): {breakdown}."
    )


def _grounded_counts_from_result(tool_name: str, result: dict) -> set[int]:
    """Exact numeric counts a tool call actually returned, for cross-checking
    against what the model later claims in its final answer -- deliberately
    narrow (only fields we know represent a real count), not a blind walk of
    the whole JSON, since that would also pick up limits/offsets/timestamps
    and produce false "unverified" flags on a correct answer."""
    if tool_name == "count_events":
        count = result.get("count")
        return {count} if isinstance(count, int) else set()
    if tool_name == "list_devices":
        return {
            d["event_count"] for d in result.get("devices_sorted_busiest_first", [])
            if isinstance(d.get("event_count"), int)
        }
    if tool_name == "search_logs":
        # Confirmed on net-flow this blind spot let a real incident through:
        # search_logs returned matching_rows=[] (a redundant keyword filter
        # had excluded the one real matching row), but the final answer
        # still said "1" anyway -- not fabricated, just silently echoed from
        # conversation history rather than drawn from this turn's actual
        # (contradicting) tool result. With search_logs never populating
        # grounded_counts at all, the grounding check below was blind to
        # this regardless of what the model claimed. len(matching_rows) is
        # exactly what this turn's tool call actually found, so it's a
        # legitimate, exact number to ground a stated count against --
        # unlike count_events/list_devices, that's the only thing worth
        # extracting here (there's no other standalone count field).
        rows = result.get("matching_rows")
        return {len(rows)} if isinstance(rows, list) else set()
    if tool_name == "anomaly_summary":
        # Covers both the reason-filtered rows (*_ranked_by_reason_count)
        # and the unfiltered totals (*_ranked_by_total_anomalies) -- whichever
        # shape this particular call produced -- under whichever field name
        # that shape uses for the count (event_count vs. anomaly_event_count).
        counts: set[int] = set()
        for key in (
            "devices_ranked_by_reason_count", "vendors_ranked_by_reason_count",
            "devices_ranked_by_total_anomalies", "vendors_ranked_by_total_anomalies",
        ):
            for row in result.get(key, []):
                value = row.get("event_count", row.get("anomaly_event_count"))
                if isinstance(value, int):
                    counts.add(value)
        return counts
    return set()


def _identifiers_from_result(tool_name: str, result: dict) -> set[str]:
    """Hostnames/IPs a tool result mentioned -- these routinely contain
    digit runs of their own (confirmed: 'SF-200-POE-DBN-01' made the claim
    extractor below misread '200' as a claimed count instead of the real
    number, '14', appearing later in the same sentence). Stripping these
    exact strings out of the answer text before counting digits removes
    that false-positive source instead of trying to out-guess it with a
    cleverer regex."""
    ids: set[str] = set()
    if tool_name == "list_devices":
        for d in result.get("devices_sorted_busiest_first", []):
            ids.update(v for v in (d.get("ip"), d.get("hostname")) if isinstance(v, str) and len(v) >= 3)
    elif tool_name == "search_logs":
        for row in result.get("matching_rows", []):
            ids.update(v for v in (row.get("hostname"), row.get("source_ip")) if isinstance(v, str) and len(v) >= 3)
    elif tool_name == "semantic_search":
        for hit in result.get("hits", []):
            ids.update(v for v in (hit.get("hostname"), hit.get("source_ip")) if isinstance(v, str) and len(v) >= 3)
    elif tool_name == "anomaly_summary":
        for key in (
            "devices_ranked_by_reason_count", "devices_ranked_by_total_anomalies", "device_breakdown_by_reason",
        ):
            for row in result.get(key, []):
                ids.update(v for v in (row.get("hostname"), row.get("source_ip")) if isinstance(v, str) and len(v) >= 3)
    return ids


# Matches a number next to a count-ish word in either order ("14 events",
# "a total of 122,319") -- deliberately anchored to those words rather than
# any bare digit, so a stray timestamp or port number in the answer text
# doesn't get mistaken for a claimed count. Hostnames/IPs are stripped from
# the text before this runs (see _identifiers_from_result) -- without that,
# this still mismatched a hostname's embedded digits for the real count.
# The first alternative allows up to 20 non-digit chars between the number
# and the word (not just \s*) -- confirmed on net-flow that "1 warning-
# severity log" otherwise didn't match at all (the real phrasing has a
# qualifier between the digit and "log"), silently skipping the grounding
# check entirely rather than correctly flagging the mismatch it was added
# to catch.
_COUNT_CLAIM_RE = re.compile(
    r"(\d[\d,]*)\D{0,20}?(?:events?|logs?|log lines?|lines?|entries|occurrences?|times?)\b"
    r"|(?:events?|logs?|log lines?|lines?|entries|count(?:ed)?|total(?:\s+of)?)\D{0,12}?(\d[\d,]*)",
    re.IGNORECASE,
)


def _extract_count_claims(text: str, known_identifiers: set[str]) -> set[int]:
    for identifier in known_identifiers:
        text = re.sub(re.escape(identifier), " ", text, flags=re.IGNORECASE)
    claims = set()
    for first, second in _COUNT_CLAIM_RE.findall(text):
        raw = first or second
        try:
            claims.add(int(raw.replace(",", "")))
        except ValueError:
            continue
    return claims


# A number the question itself used as a requested limit ("top 10", "first
# 5"), not a claim about real data -- confirmed as a grounding-check false
# positive: asked for "the top 10 log[s] for anjar MKT" (a hostname that,
# being an informal nickname rather than the real
# 'PTP_Ksara_to_Chams_Anjar', correctly matched zero rows), the model
# honestly answered that it couldn't find enough information -- but its
# answer's own "top 10 logs" phrasing, merely echoing the question, still
# got picked up by _COUNT_CLAIM_RE as a claimed count of 10 and compared
# against the real grounded result (0), producing an unwarranted "doesn't
# match" caveat on an already-honest, correct answer.
_REQUESTED_LIMIT_RE = re.compile(r"\b(?:top|first|last|give me|show me)\s+(\d{1,4})\b", re.IGNORECASE)


def _requested_limit_numbers(question: str) -> set[int]:
    return {int(n) for n in _REQUESTED_LIMIT_RE.findall(question)}

_AGENT_INSTRUCTIONS = (
    "You have tools that query this network's real, current log data. ALWAYS call a tool to get "
    "real data before answering any question involving a count, a comparison ('noisiest', "
    "'busiest', 'most'), or specific log content -- never guess or estimate from memory, and never "
    "answer from a tool's result until you've actually called it. Use list_devices for 'which "
    "device is noisiest/busiest/most active' questions (it returns devices sorted by event count "
    "already -- the first one is the answer), or to look up/disambiguate a device by a partial or "
    "casual name via its optional hostname parameter (a case-insensitive substring match). Once you "
    "know a device's exact real hostname, though, use count_events/search_logs for its actual counts "
    "or log content -- never substitute list_devices' event_count for a real count_events call. Use "
    "anomaly_summary for 'which device/vendor has the most anomalies' or 'what anomaly reasons are "
    "most common' -- it is a cumulative, ALL-TIME view (not scoped to a time period you'd give it "
    "start/end for), and never claims acknowledgment status. Use alert_rules for 'is there an alert "
    "for X' or 'what alerts are configured' -- it's CONFIGURATION, not a live count. Use "
    "silent_devices for 'which devices have gone quiet' or 'is X still reporting' -- every row in it "
    "is currently silent right now, so a device's absence from it means it IS reporting normally. Use "
    "audit_log for 'who changed/created/deleted X' or 'what changed recently' -- it NEVER contains "
    "secret values. Use relay_source_ips for 'is X IP a relay' or 'what relay IPs are configured'. For "
    "'how many events/logs' for a specific device, "
    "severity, or filter -- including comparing two time periods -- use count_events once PER time "
    "period being asked about (e.g. once for today, once for yesterday); it returns an exact total, "
    "never estimate or reuse a number from a different tool call. Use search_logs only when the "
    "actual log lines themselves are needed (not just a count), for 'show me', 'did X happen', or "
    "exact keyword questions. Use semantic_search only for 'what's going on with/related to <topic>' "
    "questions where you don't have an exact keyword to filter on. Use aggregate_events for 'how many "
    "X broken down by Y' or 'what's the split of Z' questions not covered by a more specific tool -- "
    "e.g. 'break down today's events by severity' or 'events per program for device X'. It returns "
    "exact counts already sorted, so its first entry answers a 'which <group> has the most' question "
    "too -- but prefer anomaly_summary for an anomaly-reason breakdown and list_devices for 'which "
    "device is busiest' specifically, since those already exist and are more direct. A number in your final answer must "
    "come from a tool result for that SAME device/filter/time period -- never attribute one tool "
    "call's result to a different device or period than what it was actually called with. Once every "
    "number the question needs has been retrieved, give a plain, direct final answer in your own "
    "words -- do not call another tool after that, and do not call the same tool twice with the same "
    "arguments.\n\n"
    "If a question's topic doesn't match any tool's fixed options (not a real severity/program/vendor "
    "value, not one of anomaly_summary's 8 real reason categories), do NOT guess a filter value and do "
    "NOT give up and say it can't be answered. Call semantic_search FIRST with the question's own "
    "wording to find real example log lines about that topic -- it matches by MEANING, not exact "
    "words, so it works even when nothing in the database literally says what the question says. Then "
    "look at the real `program` and `message` text those hits actually contain, and make a SECOND call "
    "-- count_events/search_logs/aggregate_events with a `keyword` copied from what those real messages "
    "actually say (and `program` set to what they actually show, if consistent) -- to get an exact, "
    "authoritative count or row set. Never answer a count/ranking for this kind of question from the "
    "semantic_search hits alone (a short top-K sample is not a real total); it only exists to tell you "
    "what real keyword/program to filter on next.\n\n"
    "Time ranges: below is a list of exact start/end values already computed for you, one per common "
    "phrase -- COPY the pair matching the question's time period character-for-character into a "
    "tool's start/end arguments. Do NOT compute a date yourself by adding/subtracting days -- "
    "confirmed unreliable in testing (e.g. 'this week' was miscomputed as next week, a future date, "
    "because the arithmetic came out backwards). If the question has no time period at all, omit "
    "start/end entirely rather than guessing one."
)

TOOL_DEFINITIONS = [
    {
        "type": "function",
        "function": {
            "name": "list_devices",
            "description": (
                "Lists devices seen in a time window with their total event count, busiest first. "
                "The answer to 'which device is noisiest/busiest/most active' is simply the first "
                "item this returns -- no further comparison needed."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "start": {"type": "string", "description": "ISO 8601 UTC start, e.g. 2026-10-01T00:00:00. Omit for 'last 24 hours'."},
                    "end": {"type": "string", "description": "ISO 8601 UTC end. Omit to mean 'now'."},
                    "hostname": {"type": "string", "description": "Optional: find devices whose hostname contains this text (case-insensitive substring match) -- use this to look up or disambiguate a device by a partial/casual name (e.g. 'anjar' finds every device with 'anjar' anywhere in its name). Omit entirely for a plain busiest-first ranking."},
                    "limit": {"type": "integer", "description": "Max devices to return. Default 10."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "anomaly_summary",
            "description": (
                "Returns TWO lists about anomalies -- a CUMULATIVE, ALL-TIME view (not scoped to any "
                "time window, matching the Anomaly Summary page), since acknowledgment review needs a "
                "stable count from the beginning, not a rolling one: (1) *_ranked_by_total_anomalies -- "
                "one row per device/vendor, already sorted by its TRUE total anomalous-event count; for "
                "'which device/vendor has the most anomalies', the first entry IS the answer, no further "
                "math needed. (2) *_breakdown_by_reason -- one row per device/vendor PER anomaly_reason "
                "(the same entity can appear several times); use this only for 'what anomaly reasons "
                "does X have' or 'what reasons are most common' -- NEVER sum or compare its numbers to "
                "answer a 'which has the most' question, since one entity's total is split across "
                "several of its rows there. Does NOT include acknowledgment status (whether someone has "
                "already reviewed/dismissed it) -- don't claim to know that from this. For 'which device/"
                "vendor has the most <a specific anomaly type>' (e.g. 'ethernet flapping', 'volume "
                "spike', 'rare templates'), set the `reason` parameter instead of guessing a keyword for "
                "search_logs -- an anomaly type is a fixed CATEGORY label applied by the ML pipeline, "
                "not necessarily a phrase that appears in the raw log message, so search_logs will "
                "usually find nothing even when the real data has plenty of matching anomalies. Do NOT "
                "use this tool, or guess a `reason`, for a concept that isn't one of the 8 real "
                "categories (e.g. 'wireless disconnections', 'deauth attacks') -- there is no category "
                "for everything; use semantic_search first to find real example messages about it, then "
                "aggregate_events or count_events with a keyword/program copied from what those real "
                "messages actually say instead."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "group_by": {"type": "string", "enum": ["device", "vendor"], "description": "'device' (default) or 'vendor'."},
                    "reason": {"type": "string", "description": "Optional: restrict to one anomaly type -- pass it in your own words ('ethernet flapping', 'volume spike'), it will be matched to the real category for you. When set, the result is already filtered AND sorted for just this type, so its first entry is the answer to 'which has the most'. If the concept isn't one of the 8 real categories, do NOT guess/pass it here (see this tool's own description for the real alternative)."},
                    "limit": {"type": "integer", "description": "Max rows to return per list. Default 10."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "correlated_incidents",
            "description": (
                "Groups anomalous events that happened close together in time across MULTIPLE devices "
                "into a single likely incident, instead of listing them as unrelated per-device alerts. "
                "Use for 'what caused this', 'is there a bigger issue', 'any incidents today', 'root "
                "cause', or 'correlated/related anomalies' -- NOT for a single device's own anomaly "
                "history (use anomaly_summary or count_events for that; a one-device cluster is never "
                "returned here at all). IMPORTANT caveat to always relay: this groups events by TIME "
                "PROXIMITY only -- there is no network topology data, so the 'root cause' returned is "
                "just the EARLIEST event in the group, a reasonable guess, not a verified causal link. "
                "Never state it as confirmed causation."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "start": {"type": "string", "description": "ISO 8601 UTC start. Omit for the last 24 hours."},
                    "end": {"type": "string", "description": "ISO 8601 UTC end. Omit for now."},
                    "vendor": {"type": "string", "description": "Optional: restrict to one vendor."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "alert_rules",
            "description": (
                "Lists configured alert rules -- name, enabled/disabled, the filters each one watches "
                "(hostname/source_ip/program/severity/predicted_category/only_anomalies), its window/"
                "threshold/cooldown, and when it last fired (last_triggered_at, null if never). Use for "
                "'is there an alert for X', 'what alerts are set up', or 'has the Y alert fired "
                "recently' (check last_triggered_at). This is CONFIGURATION, not live event data -- it "
                "does not itself count anything; for an actual count use count_events/anomaly_summary."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Optional: only rules whose name contains this text (case-insensitive). Omit to list all."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "silent_devices",
            "description": (
                "Lists devices that have gone quiet -- stopped logging past their own expected "
                "interval. Each row: hostname/source_ip, how long it's normally expected to report "
                "(expected_interval_minutes), last_seen_at, and silence_started_at (when it went quiet). "
                "Every row here IS currently silent (this list only ever holds devices presently in that "
                "state -- a device that logs again is removed from it immediately), so finding a device "
                "in this result already answers 'is X silent/quiet right now' on its own. Use for 'which "
                "devices have gone quiet/silent', 'when did X last report', or 'is X still reporting'."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "hostname": {"type": "string", "description": "Optional: only devices whose hostname contains this text (case-insensitive). Omit to list all currently-silent devices."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "audit_log",
            "description": (
                "Lists recent admin actions on this web app -- who did what, and when (e.g. "
                "'alert_rule.create', 'anomaly.acknowledge', 'credential.update', 'relay_source_ip."
                "delete'). NEVER includes secret values (SNMP credentials themselves are never "
                "logged, only that a credential for some IP was changed). Use for 'who created/"
                "deleted/changed X', 'what changed recently', or 'has anyone acknowledged this "
                "anomaly'. Most recent first."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "contains": {"type": "string", "description": "Optional: only entries whose action or target contains this text (case-insensitive), e.g. 'alert_rule' or an IP/hostname. Omit to list all recent actions."},
                    "start": {"type": "string", "description": "ISO 8601 UTC start -- only entries at or after this time. Omit for no time limit (just the most recent, per limit)."},
                    "limit": {"type": "integer", "description": "Max entries to return. Default 20."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "relay_source_ips",
            "description": (
                "Lists the source IPs configured to relay/forward syslog on behalf of other devices "
                "(with an optional note explaining each one) -- configuration, not live traffic. Use "
                "for 'is X IP a relay', 'what relay IPs are configured'."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "Optional: only entries whose IP contains this text. Omit to list all."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "count_events",
            "description": (
                "Returns the EXACT total count of log events matching the given filters -- use this, "
                "not search_logs, for any 'how many' question or when comparing counts across devices "
                "or time periods. Call it once per time period being compared (e.g. once with today's "
                "start/end, once with yesterday's) -- never reuse one call's count for a different "
                "period."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "hostname": {"type": "string"},
                    "source_ip": {"type": "string"},
                    "vendor": {"type": "string"},
                    "severity": {"type": "string", "enum": ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"], "description": "Omit entirely if the question does not ask about a specific severity -- these 8 values are the ONLY valid ones, never 'none' or 'any'."},
                    "program": {"type": "string", "description": "The syslog process/service name (e.g. 'sshd', 'kernel') -- NEVER a hostname or device name."},
                    "keyword": {"type": "string", "description": "Substring to match in the log message"},
                    "only_anomalies": {"type": "boolean"},
                    "start": {"type": "string", "description": "ISO 8601 UTC start"},
                    "end": {"type": "string", "description": "ISO 8601 UTC end"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_logs",
            "description": (
                "Searches the raw log events with exact filters (hostname, source IP, severity, "
                "program, a message keyword, whether flagged anomalous) and returns the matching rows "
                "themselves. Use only when the actual log content is needed (e.g. 'show me', 'did X "
                "happen') -- for a count, use count_events instead."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "hostname": {"type": "string"},
                    "source_ip": {"type": "string"},
                    "vendor": {"type": "string"},
                    "severity": {"type": "string", "enum": ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"], "description": "Omit entirely if the question does not ask about a specific severity -- these 8 values are the ONLY valid ones, never 'none' or 'any'."},
                    "program": {"type": "string", "description": "The syslog process/service name (e.g. 'sshd', 'kernel') -- NEVER a hostname or device name."},
                    "keyword": {"type": "string", "description": "Substring to match in the log message"},
                    "only_anomalies": {"type": "boolean"},
                    "start": {"type": "string", "description": "ISO 8601 UTC start"},
                    "end": {"type": "string", "description": "ISO 8601 UTC end"},
                    "limit": {"type": "integer", "description": "Max rows to return. Default 20."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "semantic_search",
            "description": (
                "Finds log lines similar in MEANING to a short phrase, even without shared words -- "
                "e.g. 'authentication failures' can match a line that says 'login rejected'. This is "
                "the GENERAL fallback for any topic that doesn't match an exact field/category/keyword "
                "you already know -- use it FIRST, before concluding a topic 'isn't in the database' or "
                "guessing a filter value. Its hits are a small relevance-ranked SAMPLE, not a real "
                "count -- never answer a count/ranking question from these hits alone. Instead, read "
                "the real `program` and `message` text the hits actually contain, then make a SECOND "
                "call (count_events/search_logs/aggregate_events) with a `keyword`/`program` copied "
                "from what those real messages say, to get an exact, authoritative total."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "phrase": {"type": "string", "description": "What to search for, in plain language"},
                    "source_ip": {"type": "string"},
                    "vendor": {"type": "string"},
                    "start": {"type": "string"},
                    "end": {"type": "string"},
                    "limit": {"type": "integer", "description": "Default 10"},
                },
                "required": ["phrase"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "aggregate_events",
            "description": (
                "Flexible grouped count over ALL log events -- use for any 'how many X broken down "
                "by Y' or 'what's the split of Z' question not covered by a more specific tool. "
                "Examples: 'break down today's events by severity', 'how many events per program for "
                "device X', 'what's the split of predicted categories this week', 'count of events by "
                "vendor'. Returns each group's exact count, already sorted busiest first -- the first "
                "entry IS the answer to 'which <group> has the most'. Prefer a more specific tool when "
                "one exists: count_events for a single total with no breakdown, anomaly_summary for "
                "'which device/vendor has the most anomalies' or a breakdown by anomaly reason, "
                "list_devices for 'which device is busiest'."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "group_by": {
                        "type": "array",
                        "items": {"type": "string", "enum": list(log_search_service.GROUP_BY_COLUMNS)},
                        "description": "1-3 columns to break the count down by, e.g. ['severity'] or ['vendor', 'program'].",
                    },
                    "hostname": {"type": "string"},
                    "source_ip": {"type": "string"},
                    "vendor": {"type": "string"},
                    "severity": {"type": "string", "enum": ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"], "description": "Omit entirely if the question does not ask about a specific severity -- these 8 values are the ONLY valid ones, never 'none' or 'any'."},
                    "program": {"type": "string", "description": "The syslog process/service name (e.g. 'sshd', 'kernel') -- NEVER a hostname or device name."},
                    "predicted_category": {"type": "string"},
                    "reason": {"type": "string", "description": "Optional: restrict to one anomaly type, in your own words ('ethernet flapping') -- matched to the real category for you, same as anomaly_summary's reason parameter."},
                    "keyword": {"type": "string", "description": "Substring to match in the log message"},
                    "only_anomalies": {"type": "boolean"},
                    "start": {"type": "string", "description": "ISO 8601 UTC start"},
                    "end": {"type": "string", "description": "ISO 8601 UTC end"},
                    "limit": {"type": "integer", "description": "Max groups to return. Default 20."},
                },
                "required": ["group_by"],
            },
        },
    },
]

# Real tool names, derived rather than duplicated, so a token matching one
# of these (e.g. 'list_devices' itself, mentioned in a model's narrated
# fake tool-call text -- see the data_tool_calls == 0 grounding check
# below) isn't mistaken for a claimed device/identifier.
_TOOL_NAMES = frozenset(t["function"]["name"] for t in TOOL_DEFINITIONS)


def _relative_time_bounds(now: datetime) -> dict[str, tuple[datetime, datetime]]:
    """Real Python arithmetic for the relative-time phrases this app's
    questions actually use, computed once and shared by both the prompt
    hint below (for the model to copy) and _detect_comparison_periods
    (which bypasses the model entirely for a detected today/yesterday/this
    week comparison) -- see both call sites for why neither trusts the
    model to derive these itself.

    'last week' is a genuinely DIFFERENT window from 'this week' -- the 7
    days immediately before it, i.e. days 8-14 ago -- not just another
    name for the same trailing week. Confirmed as a real gap while
    building trend questions ("is traffic increasing this week vs last
    week"): 'last week' used to be grouped as an ALIAS of 'this week' in
    _PERIOD_PHRASE_ALIASES (alongside 'past week', which genuinely IS a
    synonym for the same trailing-7-days window), so a question naming
    both 'this week' and 'last week' only ever matched ONE period, not
    two -- _detect_comparison_periods needs 2+ matches, so this fell
    through to the fully unguided generic path with no deterministic
    handling at all, for what is arguably the single most natural
    week-over-week trend question there is."""
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    yesterday_start = today_start - timedelta(days=1)
    week_start = now - timedelta(days=7)
    last_week_start = now - timedelta(days=14)
    # "this month"/"last month" and "this hour"/"last hour" -- confirmed
    # live as a real gap: neither granularity was covered at all, so a
    # question naming either fell through to the model's own date
    # arithmetic with no precomputed hint and no deterministic comparison
    # detection, the exact failure mode ("this week vs last week" getting
    # the subtraction backwards) this whole mechanism exists to prevent.
    # Trailing windows, same semantics as this week/last week above (NOT
    # calendar-month/hour-aligned) -- "this month" is the last 30 days, not
    # the 1st of the current calendar month.
    month_start = now - timedelta(days=30)
    last_month_start = now - timedelta(days=60)
    hour_start = now - timedelta(hours=1)
    last_hour_start = now - timedelta(hours=2)
    # Proactive coverage (requested directly, not a reactive live-bug fix):
    # "last N hours" is extremely common NOC/on-call phrasing ("what
    # happened in the last 24 hours") that neither the day-granularity
    # phrases above nor _N_UNITS_BEFORE_RE (day/week units only) covered at
    # all. Trailing windows ending at `now`, same semantics as every other
    # entry here.
    return {
        "today": (today_start, now),
        "yesterday": (yesterday_start, today_start),
        "this week": (week_start, now),
        "last week": (last_week_start, week_start),
        "this month": (month_start, now),
        "last month": (last_month_start, month_start),
        "this hour": (hour_start, now),
        "last hour": (last_hour_start, hour_start),
        "last 12 hours": (now - timedelta(hours=12), now),
        "last 24 hours": (now - timedelta(hours=24), now),
        "last 48 hours": (now - timedelta(hours=48), now),
    }


def _relative_time_ranges_hint(now: datetime) -> str:
    """Precomputed start/end literals for common relative-time phrases, for
    the model to copy verbatim instead of computing itself -- confirmed on
    net-flow that giving it only the current date/time and a rule to apply
    ('subtract 7 days') isn't enough: it still got the arithmetic backwards
    (added 7 days, landing on a future date) and separately produced a
    zero-width start==end window for 'today'. Real arithmetic, done once
    here in Python, removes that failure mode entirely."""
    bounds = _relative_time_bounds(now)
    fmt = "%Y-%m-%dT%H:%M:%S"
    today_start, today_end = bounds["today"]
    yesterday_start, yesterday_end = bounds["yesterday"]
    week_start, week_end = bounds["this week"]
    last_week_start, last_week_end = bounds["last week"]
    return (
        f"today: start={today_start.strftime(fmt)}, end={today_end.strftime(fmt)}\n"
        f"yesterday: start={yesterday_start.strftime(fmt)}, end={yesterday_end.strftime(fmt)}\n"
        f"this week / past week: start={week_start.strftime(fmt)}, end={week_end.strftime(fmt)}\n"
        f"last week (a DIFFERENT, earlier 7-day window than 'this week'): "
        f"start={last_week_start.strftime(fmt)}, end={last_week_end.strftime(fmt)}"
    )


# Phrase aliases that map onto the same _relative_time_bounds() key -- "this
# week" and "past week" are genuine synonyms for the same trailing-7-days
# window (see the original noisiest-device incident, which used "this
# week"). "last week" is its own, separate entry below -- it names a
# DIFFERENT window (the 7 days before "this week"'s), not another name for
# the same one; see _relative_time_bounds' docstring for the trend-question
# incident that gap caused.
_PERIOD_PHRASE_ALIASES: list[tuple[str, tuple[str, ...]]] = [
    ("today", ("today",)),
    ("yesterday", ("yesterday",)),
    ("this week", ("this week", "past week")),
    ("last week", ("last week",)),
    ("this month", ("this month", "past month")),
    ("last month", ("last month",)),
    ("this hour", ("this hour", "past hour")),
    ("last hour", ("last hour",)),
    # Proactive coverage (requested directly, not a reactive live-bug fix) --
    # see _relative_time_bounds' own comment for why these were missing.
    ("last 12 hours", ("last 12 hours", "past 12 hours")),
    # "overnight" deliberately excluded here -- it doesn't actually mean
    # "the last 24 hours" (more like a specific ~10pm-6am span), and
    # labeling an answer "last 24 hours" when the user said "overnight"
    # would misstate what was actually checked.
    ("last 24 hours", ("last 24 hours", "past 24 hours")),
    ("last 48 hours", ("last 48 hours", "past 48 hours")),
]

_NUMBER_WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
}
# "<N> days ago/before/back" -- confirmed on net-flow as a real gap: only the
# three fixed phrases above were covered, so "three days before" fell through
# to the old generic nudge+grounding path, which produced a redundant
# duplicate tool call and a final answer that silently dropped "today" from
# the comparison entirely (reporting one blended number instead of two).
# Unlike arbitrary date phrasing ("last Monday", "the 1st of October"), which
# can't practically be enumerated, "N days ago" is a small, well-defined
# pattern worth parsing directly rather than hardcoding every example of it.
# \d{1,4} (not {1,3}) to allow the bound below (up to 3650) to actually be
# reachable -- a 3-digit cap on the regex silently truncated any 4+ digit
# day count before _MAX_N_DAYS_AGO ever got a chance to validate it.
_N_DAYS_AGO_RE = re.compile(
    r"\b(\d{1,4}|" + "|".join(_NUMBER_WORDS) + r")\s+days?\s+(?:ago|before|back)\b", re.IGNORECASE,
)
# `events` has no TTL (retained indefinitely by explicit design choice -- see
# clickhouse/init.sql) so there's no principled reason to reject a count
# further back than 365 days. Confirmed on net-flow as a real gap, not just
# a theoretical one: "how many events 400 days ago" fell outside the old
# 1-365 bound, so NONE of the deterministic machinery below (or even the
# precomputed today/yesterday/this-week hints) applied, and the model was
# left to invent its own window -- it produced a 3-month span in entirely
# the wrong part of the calendar (nowhere near 400 real days before now).
# The answer still came back 0 and so LOOKED fine, purely because this young
# deployment has no data in either the real or the fabricated window -- with
# real historical data, this would have confidently answered the wrong
# question with no grounding-check mismatch to catch it (the model honestly
# echoed what its own, wrongly-windowed tool call returned). 3650 (10 years)
# is a generous bound that covers any realistic query while still rejecting
# pathological input that could otherwise overflow datetime arithmetic.
_MAX_N_DAYS_AGO = 3650


def _parse_n_days_ago(question: str, now: datetime) -> tuple[str, datetime, datetime] | None:
    match = _N_DAYS_AGO_RE.search(question.lower())
    if not match:
        return None
    raw = match.group(1)
    n = int(raw) if raw.isdigit() else _NUMBER_WORDS[raw]
    if not 1 <= n <= _MAX_N_DAYS_AGO:
        return None
    day_start = (now - timedelta(days=n)).replace(hour=0, minute=0, second=0, microsecond=0)
    return f"{n} day(s) ago", day_start, day_start + timedelta(days=1)


def _detect_relative_day_shift(question: str) -> int | None:
    """How many days to shift an ALREADY-EXPLICIT source_ip+start+end
    window back for a bare "same time but for <relative day>" follow-up --
    e.g. "give me the same time but for yesterday" after an "Explain this
    anomaly" question means keep the exact device and exact time-of-day
    span, just move the date back a day. This is a different meaning than
    _detect_single_period's "yesterday" (a full midnight-to-midnight day,
    correct for a bare count/ranking question with no window of its own
    already in hand) -- so this is its own, separate detector, not a reuse
    of that one's absolute day boundaries. Only consulted by ask() when an
    explicit source_ip+start+end is already present; harmless no-op
    otherwise since there's no existing window for it to shift.

    Typo-tolerant on purpose: confirmed live as a real, not hypothetical,
    need -- "give me same time but for yeterafy" (a garbled "yesterday", no
    shared prefix for a simple startswith/regex check to catch) got treated
    as a literal, meaningless search keyword instead of a day-shift
    request, with the explicit UI filter's own date silently left
    unchanged. A plain exact-substring check (same style as
    _PERIOD_PHRASE_ALIASES) can't recover a typo this garbled; a
    similarity-ratio check against the real word can, without needing to
    enumerate every possible misspelling by hand.

    Uses _N_UNITS_BEFORE_RE (not _N_DAYS_AGO_RE) -- a confirmed-live
    superset covering "N day(s)/week(s) ago/before/back" (the latter unit
    this function never recognized before: "what about last week?" fell
    all the way through to the ORIGINAL unmodified window, re-showing the
    very first turn's answer identically, since nothing downstream re-
    examines query.start/end once set). The bare "last week" phrase (no
    number at all) gets its own fixed check right after, same convention
    as _PERIOD_PHRASE_ALIASES elsewhere -- but that list is for a
    different question shape (an absolute, self-contained period) and
    isn't reused here on purpose, consistent with this function's own
    existing "separate detector" reasoning above.

    EXCLUDES a question that also matches _THIS_DATE_RE ("...before this
    date"/"...before that day") -- confirmed live as a real, reproduced
    double-shift bug: "the same device one week befor this date" matches
    _N_UNITS_BEFORE_RE same as a bare "one week before" would, but an
    explicit "this date" anchor is _resolve_log_listing_date_filter's own,
    more specific territory (it anchors on the window's ORIGINAL start,
    computed later in ask()) -- letting THIS function also fire shifted
    the window back 7 days here first, then _resolve_log_listing_date_
    filter shifted the ALREADY-SHIFTED start back another 7, landing two
    weeks back instead of one. The two mechanisms' scopes are meant to be
    disjoint: a bare relative amount with no anchor phrase belongs here,
    an explicitly anchored one belongs there."""
    lowered = question.lower()
    units_before = _N_UNITS_BEFORE_RE.search(lowered)
    if units_before and not _THIS_DATE_RE.search(lowered):
        raw, unit = units_before.groups()
        n = int(raw) if raw.isdigit() else _NUMBER_WORDS[raw]
        days = n * 7 if unit.lower() == "week" else n
        if 1 <= days <= _MAX_N_DAYS_AGO:
            return days
    if _LAST_WEEK_SHIFT_RE.search(lowered):
        return 7
    for word in re.findall(r"[a-z]+", lowered):
        # Length-gated so a short, common word (e.g. "yet", "fry") can't
        # drift into a false-positive match purely by being short enough
        # for the ratio to tolerate -- "yesterday" is 9 letters, so this
        # only even considers words in roughly the same ballpark.
        if len(word) >= 6 and SequenceMatcher(None, word, "yesterday").ratio() >= 0.75:
            return 1
    return None


_LAST_WEEK_SHIFT_RE = re.compile(r"\blast week\b", re.IGNORECASE)


# D[D]-M[M]-YYYY or D[D]/M[M]/YYYY -- confirmed live as this user's own
# typed convention ("20-11-2026" for November 20th), distinct from the
# UI's own date/time pickers (which display month-first, "11/20/2026").
# Day-first whenever the first number can't possibly be a month (>12);
# when genuinely ambiguous (both <=12), day-first is still assumed, since
# that's this user's demonstrated convention and a silent wrong guess
# either way is equally possible -- there's no principled way to resolve
# "03-04-2026" from the text alone, so this picks the convention actually
# confirmed in live use rather than the UI's own, different one.
_EXPLICIT_DATE_RE = re.compile(r"\b(\d{1,2})[-/](\d{1,2})[-/](\d{4})\b")


def _parse_explicit_date(text: str) -> datetime | None:
    match = _EXPLICIT_DATE_RE.search(text)
    if not match:
        return None
    a, b, year = (int(g) for g in match.groups())
    day, month = (a, b) if a > 12 else (b, a) if b > 12 else (a, b)
    try:
        return datetime(year, month, day, tzinfo=timezone.utc)
    except ValueError:
        return None


# "between <date1> and <date2>" -- a full WINDOW REPLACEMENT for an
# already-explicit source_ip+start+end window, a different shape than
# _detect_relative_day_shift's single-anchor relative shift: the user
# named two actual calendar dates spanning potentially many days, not a
# relative amount to shift the existing narrow time-of-day window by.
# Year is OPTIONAL in each token (confirmed live: "between 20/11 and
# 2/12" named no year at all) -- defaults to the existing window's own
# year when omitted, same day-first-when-unambiguous convention as
# _parse_explicit_date, but kept as a SEPARATE regex/parser rather than
# reusing _EXPLICIT_DATE_RE directly, since that one requires an exact
# 4-digit year and is already relied on elsewhere exactly as strict.
_BETWEEN_DATES_RE = re.compile(
    r"\bbetween\s+(\d{1,2}[-/]\d{1,2}(?:[-/]\d{2,4})?)\s+and\s+(\d{1,2}[-/]\d{1,2}(?:[-/]\d{2,4})?)\b",
    re.IGNORECASE,
)
_DATE_TOKEN_RE = re.compile(r"^(\d{1,2})[-/](\d{1,2})(?:[-/](\d{2,4}))?$")


def _parse_date_token(token: str, default_year: int) -> datetime | None:
    match = _DATE_TOKEN_RE.match(token)
    if not match:
        return None
    a, b, year_raw = match.groups()
    a, b = int(a), int(b)
    year = default_year
    if year_raw:
        year = int(year_raw) + 2000 if len(year_raw) == 2 else int(year_raw)
    day, month = (a, b) if a > 12 else (b, a) if b > 12 else (a, b)
    try:
        return datetime(year, month, day, tzinfo=timezone.utc)
    except ValueError:
        return None


def _detect_explicit_window_override(
    question: str, now: datetime, existing_start: datetime | None,
) -> tuple[datetime, datetime] | None:
    """Confirmed live as a real, reproduced gap: "between 20/11 and 2/12"
    (asked right after a "what about last week?" that itself had no
    effect yet, in the same thread) was silently ignored entirely -- every
    deterministic path, the single-window explain-anomaly force-resolve
    included, fell back to the ORIGINAL unmodified window, re-showing the
    very first turn's answer identically for a third time in the same
    conversation. Spans whole days end to end (`end` is exclusive, one day
    past the later date, so that date's own full day is included) rather
    than preserving the original narrow time-of-day slice -- the user
    named two actual calendar dates, which only makes sense as "show me
    this whole span," not "same 25 minutes, shifted." If the two parsed
    dates come out reversed (typed out of order), they're swapped rather
    than treated as invalid -- there's no ambiguity worth rejecting a
    clearly-intended range over."""
    match = _BETWEEN_DATES_RE.search(question)
    if not match:
        return None
    default_year = (existing_start or now).year
    d1 = _parse_date_token(match.group(1), default_year)
    d2 = _parse_date_token(match.group(2), default_year)
    if not d1 or not d2:
        return None
    if d1 > d2:
        d1, d2 = d2, d1
    return d1, d2 + timedelta(days=1)


# Same units as _N_DAYS_AGO_RE, but naming an EXPLICIT anchor ("one week
# before 20-11-2026") or the conversation's own already-active window
# ("one week before this date"/"this day") -- a different question shape
# than _detect_relative_day_shift's "same time but for <relative day>"
# (which shifts an existing window relative to itself, no anchor phrase at
# all). "week" is a genuinely distinct unit here (not just "days" spelled
# differently), since _N_DAYS_AGO_RE never matches "week" at all.
# "befor(e)?" tolerates the exact live typo confirmed in this session's own
# transcript ("one week befor this date") -- same typo-tolerance precedent
# as _detect_relative_day_shift's own fuzzy "yesterday" match, just via a
# plain regex alternation here since the targeted word is short enough
# that a stray dropped letter is simple to enumerate directly.
_N_UNITS_BEFORE_RE = re.compile(
    r"\b(\d{1,4}|" + "|".join(_NUMBER_WORDS) + r")\s+(day|week)s?\s+(?:ago|back|befor(?:e)?)\b",
    re.IGNORECASE,
)
_THIS_DATE_RE = re.compile(r"\b(?:this|that)\s+dat?e?\b", re.IGNORECASE)


def _resolve_log_listing_date_filter(
    question: str, now: datetime, existing_start: datetime | None, existing_end: datetime | None,
) -> tuple[str, datetime, datetime] | None:
    """Deterministic date-range resolution for a plain, KEYWORD-LESS "give
    me the logs <date qualifier>" request -- see the new force-resolve
    block in ask() that calls this for the confirmed live gap this closes.
    Deliberately separate from _detect_single_period/_detect_named_periods
    (which only know a small fixed set of relative phrases -- today/
    yesterday/this week/N days ago, all anchored to `now`) and from
    _detect_relative_day_shift (anchored to the window's OWN existing
    start, with no explicit date in the question at all): this handles an
    EXPLICIT date or an explicit anchor phrase instead, in either
    direction (before/after), which neither of those cover.

    Returns (label, start, end) or None if the question names no
    resolvable date qualifier at all -- callers fall through to whatever
    they'd otherwise do (the general model loop) in that case, exactly as
    if this had never run."""
    lowered = question.lower()
    explicit = _parse_explicit_date(question)
    if explicit:
        if "before" in lowered or "befor" in lowered:
            return f"before {explicit.date().isoformat()}", _ALL_TIME_START, explicit
        if "after" in lowered:
            return f"after {explicit.date().isoformat()}", explicit, now
        # A bare date mention with neither before/after is too ambiguous to
        # act on deterministically (does it mean "on that day", "up to
        # it", "from it"?) -- falls through below rather than guessing.
    shift_match = _N_UNITS_BEFORE_RE.search(lowered)
    if shift_match:
        raw, unit = shift_match.groups()
        n = int(raw) if raw.isdigit() else _NUMBER_WORDS[raw]
        if not 1 <= n <= _MAX_N_DAYS_AGO:
            return None
        days = n * 7 if unit.lower() == "week" else n
        if explicit:
            anchor_midnight = explicit
        elif _THIS_DATE_RE.search(lowered):
            anchor = existing_start or now
            anchor_midnight = anchor.replace(hour=0, minute=0, second=0, microsecond=0)
        else:
            return None
        shifted = anchor_midnight - timedelta(days=days)
        return f"{n} {unit.lower()}(s) before {anchor_midnight.date().isoformat()}", shifted, anchor_midnight
    return None


def _detect_comparison_periods(question: str, now: datetime) -> list[tuple[str, datetime, datetime]] | None:
    """If the question names (at least) two of today/yesterday/this week,
    returns their exact boundaries so ask() can fetch both deterministically
    instead of trusting the model's own tool-call arguments and its own
    labeling of which number belongs to which period.

    Confirmed on net-flow this was necessary, not just defensive: asked to
    compare one device's count today vs. yesterday, the model's own first
    tool call used the right start (yesterday's midnight) but the wrong end
    (now, instead of today's midnight) -- silently turning "yesterday" into
    "yesterday+today combined" -- and then its final answer swapped which
    raw number it called "today" vs. "yesterday" on top of that. Both
    numbers were individually real (each came from an actual tool call), so
    the grounding check in ask() didn't catch it; only recomputing the
    periods ourselves and supplying pre-labeled results removes the model's
    chance to make either mistake.

    Returns None (falls back to the generic nudge + grounding-check safety
    net in ask()) when fewer than two known period phrases are mentioned --
    e.g. a device-vs-device comparison with only one implied timeframe, or
    a comparison with no relative-time phrase at all. Also recognizes "N
    days ago/before/back" (see _parse_n_days_ago) as a third kind of period,
    alongside the three fixed phrases -- e.g. "today vs. three days before"."""
    matched = _detect_named_periods(question, now)
    return matched[:2] if len(matched) >= 2 else None


def _detect_named_periods(question: str, now: datetime) -> list[tuple[str, datetime, datetime]]:
    bounds = _relative_time_bounds(now)
    lowered = question.lower()
    matched = [
        (label, *bounds[label])
        for label, phrases in _PERIOD_PHRASE_ALIASES
        if any(phrase in lowered for phrase in phrases)
    ]
    n_days_ago = _parse_n_days_ago(question, now)
    if n_days_ago:
        matched.append(n_days_ago)
    return matched


def _detect_single_period(question: str, now: datetime) -> tuple[str, datetime, datetime] | None:
    """Like _detect_comparison_periods, but for a question naming exactly
    ONE relative-time phrase (today/yesterday/this week/N days ago) rather
    than two to compare -- e.g. a bare follow-up like 'what about
    yesterday?'.

    Confirmed necessary on net-flow: with no deterministic path for a
    single-period question, the model was left to copy the precomputed
    boundary from the prompt itself -- and failed, twice in a row, in two
    different ways ('what about yesterday?' produced a zero-width
    start==end window; the next turn's 'yesterday' produced an INVERTED
    start-after-end window). Both returned count=0, which looked like
    agreement between two independent checks but was actually the same
    structural guarantee twice over: a degenerate window can only ever
    return 0, whether or not the device had any real activity. This closes
    that gap the same way the two-period case was already closed: the
    model is not trusted to reproduce a date boundary via its own token
    generation, however clearly it's spelled out for it."""
    matched = _detect_named_periods(question, now)
    return matched[0] if len(matched) == 1 else None


# How many prior turns to replay into the prompt -- the frontend may send up
# to 10 (see ConversationTurn's schema limit), but each one adds real prompt
# size on top of an already-slow CPU-only generation, so this trims further
# to just enough for a typical "what about X" follow-up to resolve what it's
# asking about.
_MAX_HISTORY_TURNS_IN_PROMPT = 4


def _format_history(history: list[ConversationTurn]) -> str:
    """Prior Q&A turns, bounded and truncated, for ask()'s opening prompt --
    this is what makes a follow-up like 'what about yesterday?' resolvable
    at all, since each turn is otherwise answered from nothing but the
    current question (see ask()'s own history-less behavior before this).

    Deliberately NOT a replay of each turn's full tool-call trace (messages,
    tool results, etc.) -- only the final question/answer text. Replaying
    full traces would both bloat the prompt far more on top of an already
    slow CPU-only generation, and risk the model treating an old tool
    result as still valid for a brand new question when it may no longer
    be (time has passed; "today's count" from 10 minutes ago is already
    stale). The explicit instruction below exists because of that -- a
    model that just restates an old number without re-verifying it
    reintroduces the exact class of bug this project spent this session
    fixing, just one conversation turn removed."""
    if not history:
        return ""
    recent = history[-_MAX_HISTORY_TURNS_IN_PROMPT:]
    lines = [
        "Earlier in this conversation (context only -- time has passed, so re-verify with a fresh "
        "tool call before restating any number from here rather than assuming it's still current). "
        "If the CURRENT question doesn't name a device/host/filter of its own (e.g. 'what about "
        "yesterday?'), it means the SAME one as the most recent turn below -- use that exact "
        "device/filter in your tool call, never switch to an unfiltered or different one just "
        "because the current question didn't repeat it:"
    ]
    for turn in recent:
        lines.append(f"Q: {turn.question}")
        lines.append(f"A: {_truncate(turn.answer, _MAX_MESSAGE_CHARS_IN_PROMPT)}")
    return "\n".join(lines)


# Hostnames/IPs/device ids mentioned in prior turns routinely contain digit
# runs of their own (e.g. 'SF-200-POE-DBN-01') -- confirmed as a real false
# positive: a follow-up's answer that merely REPEATED a device name from
# history (without that name appearing in any tool call/result THIS turn,
# so _identifiers_from_result never saw it) had its embedded "200" misread
# as an ungrounded claimed count. Token shape mirrors _identifiers_from_result's
# intent (hostnames mix letters/digits/hyphens) rather than attempting real
# hostname validation.
_IDENTIFIER_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,}")

# Confirmed as a real, reproduced bug on net-flow: "top n for today with
# ethernet flapping" is answered via _anomaly_summary_plain_answer, whose
# own template literally writes "anomaly_reason='interface_flapping'" into
# the answer text (see that function below). That answer then sits in
# conversation history like any other turn -- and the underscore in
# "anomaly_reason" is exactly the separator _looks_like_identifier_token
# was widened to accept for real hostnames like 'PTP_Ksara_to_Chams_Anjar'.
# A later bare follow-up ("what about last month") swept that schema field
# name up as if it were the device the previous turn was about, and
# count_events was then called with hostname='anomaly_reason' -- a
# deterministically-computed but nonsense answer (0 events), not even a
# model hallucination. These are our own internal field names, not
# anything a real hostname/IP could ever collide with, so they're excluded
# outright rather than patching each template that might echo one.
#
# Excluding just "anomaly_reason" isn't enough on its own: with that token
# gone, the SAME text's next identifier-shaped token is the quoted VALUE
# right after it ("interface_flapping", an anomaly CATEGORY, not a
# hostname either) -- confirmed by re-running the reproduction after the
# first fix attempt. _VALID_ANOMALY_REASONS (defined below) is excluded
# for the same reason: every one of its values is exactly the kind of
# underscore-separated, 4+ char token this check exists to accept for real
# hostnames, and every one of them routinely appears in our own answer/note
# text precisely because that's what this feature discloses anomaly
# categories by.
_SCHEMA_FIELD_TOKENS = frozenset({
    "anomaly_reason", "anomaly_reasons", "anomaly_event_count",
    "event_count", "device_count",
})


def _looks_like_identifier_token(tok: str) -> bool:
    """A hostname/IP/device-id token, as opposed to an ordinary English word
    that happens to match _IDENTIFIER_TOKEN_RE's shape. Originally required
    a digit AND a letter (hostnames 'routinely' mix both, e.g.
    'SF-200-POE-DBN-01') -- confirmed wrong on net-flow (Test 7) for a
    purely alphabetic, underscore-separated hostname
    ('PTP_Ksara_to_Chams_Anjar'): it never satisfied the digit requirement,
    so it was silently invisible to every identifier-tracking path that
    uses this check, including the one meant to carry it across a
    follow-up turn. A token now also qualifies via a separator character
    (_, -, .) instead of a digit -- still excludes plain prose words like
    'today'/'events', which have neither digits nor separators. Also
    excludes _SCHEMA_FIELD_TOKENS and _VALID_ANOMALY_REASONS (forward
    reference -- defined later in this module, but only looked up when this
    function is actually called, by which point the module is fully
    loaded) -- see _SCHEMA_FIELD_TOKENS's comment for the live bug this
    closes.
    """
    return (
        len(tok) >= 4
        and tok.lower() not in _SCHEMA_FIELD_TOKENS
        and tok.lower() not in _VALID_ANOMALY_REASONS
        and any(c.isalpha() for c in tok)
        and (any(c.isdigit() for c in tok) or any(c in "_-." for c in tok))
    )


def _strip_trailing_punctuation(tok: str) -> str:
    """A plain prose word directly followed by sentence punctuation
    ('today.', at the end of a sentence) is swept up by _IDENTIFIER_TOKEN_RE
    (its char class includes '.') and, since a trailing '.' alone now
    satisfies _looks_like_identifier_token's separator check, would
    otherwise false-positive as a device-id-shaped token. Stripped before
    that check runs so only real embedded separators ('SW-42-Beirut',
    'PTP_Ksara_to_Chams_Anjar') still qualify."""
    return tok.rstrip(".,!?;:")


def _identifiers_from_history(history: list[ConversationTurn]) -> set[str]:
    out: set[str] = set()
    for turn in history:
        for text in (turn.question, turn.answer):
            for raw_tok in _IDENTIFIER_TOKEN_RE.findall(text):
                tok = _strip_trailing_punctuation(raw_tok)
                if _looks_like_identifier_token(tok):
                    out.add(tok)
    return out


def _describe_trend(
    labeled_counts: list[dict], comparison_periods: list[tuple[str, datetime, datetime]],
) -> str | None:
    """A pre-computed, deterministic change-over-time description for a
    two-period comparison -- built for 'is traffic increasing/decreasing'
    trend questions, but applies to any two-period comparison. Confirmed
    necessary by this whole session's pattern, not just convenient: handed
    two correct, grounded counts, the model would otherwise have to
    compute a percentage change and a direction itself -- exactly the kind
    of mental arithmetic already shown repeatedly unreliable here (digit
    transcription, cross-row summation). Orders by the periods' ACTUAL
    start time, not list/mention order, which isn't necessarily
    chronological -- e.g. 'today' is listed before 'yesterday' in
    _PERIOD_PHRASE_ALIASES despite being the later period -- so "increased"
    always means earlier-period-to-later-period, regardless of which
    order the question named them in or which order count_events was
    called for them.
    """
    if len(labeled_counts) != 2 or len(comparison_periods) != 2:
        return None
    by_start = sorted(zip(comparison_periods, labeled_counts), key=lambda pair: pair[0][1])
    (earlier_label, _, _), earlier_entry = by_start[0]
    (later_label, _, _), later_entry = by_start[1]
    earlier_count, later_count = earlier_entry["count"], later_entry["count"]
    delta = later_count - earlier_count
    if earlier_count:
        pct_str = f"{abs(delta) / earlier_count * 100:.1f}%"
    else:
        pct_str = "undefined (0 in the earlier period)" if delta else "0%"
    if delta > 0:
        direction = f"increased by {delta} ({pct_str})"
    elif delta < 0:
        direction = f"decreased by {abs(delta)} ({pct_str})"
    else:
        direction = "stayed exactly the same"
    return f"From {earlier_entry['period']} ({earlier_count}) to {later_entry['period']} ({later_count}): {direction}."


def _describe_filter_scope(filter_args: dict) -> str | None:
    """Human-readable summary of which device/vendor/keyword/etc. a
    deterministic override's count is actually scoped to, for folding into
    the instruction the override hands back to the model (or, for
    _period_override_plain_answer below, directly into the final answer
    text itself). Confirmed as a real gap: scoped to source_ip=
    172.20.17.68 via an explicit UI filter (a real, grounded, correctly-
    filtered count), the model's own final answer still phrased it as
    "events on the network today" -- implying unfiltered -- because
    nothing in the override's result told it this was scoped to one
    device rather than the whole network. Returns None when nothing
    scopes the query (a genuine network-wide count), so the caller can
    state that plainly instead of naming an empty scope.

    keyword/program/severity were added alongside the original hostname/
    source_ip/vendor fields after a second, distinct confirmed incident:
    "what about the devices today" (a bare follow-up) correctly inherited
    only the device identity from the prior turn -- by design, a bare
    follow-up's filter is replaced ENTIRELY with just that one identity,
    see _filter_args_for_period_override -- so the real count_events call
    behind it carried no keyword filter at all. But the model's own final
    restatement invented "with the keyword 'disconnected'" anyway, drawn
    from earlier conversation context rather than this call's actual
    arguments -- a technically real, grounded number (it IS in
    grounded_counts) described as measuring something it never actually
    filtered by, which the existing count-claim grounding check cannot
    catch (it only verifies a claimed NUMBER appears somewhere in
    grounded_counts, not what that number is claimed to represent).
    Covering keyword/program/severity here means a deterministic override
    that MEANT to disclose "keyword=X" now does so accurately -- but the
    real, structural fix for the case where the override carried NO
    keyword at all is _period_override_plain_answer bypassing the model's
    own restatement entirely, the same lesson _anomaly_summary_plain_answer
    already drew for a different tool."""
    parts = [
        f"{field}={value}"
        for field, value in (
            ("hostname", filter_args.get("hostname")),
            ("source_ip", filter_args.get("source_ip")),
            ("vendor", filter_args.get("vendor")),
            ("keyword", filter_args.get("keyword")),
            ("program", filter_args.get("program")),
            ("severity", filter_args.get("severity")),
        )
        if value
    ]
    return ", ".join(parts) if parts else None


def _period_override_plain_answer(
    filter_args: dict,
    labeled_counts: list[dict],
    comparison_periods: list[tuple[str, datetime, datetime]] | None,
    hostname_resolution_note: str | None,
) -> str:
    """Builds the final answer directly from a resolved count_events period
    override (a single named period, or a comparison of several),
    bypassing any further model call entirely -- same rationale, and
    closing the same class of bug, as _anomaly_summary_plain_answer:
    asking the model to merely restate an already-known, exact number
    adds no information and is pure latency/reliability risk, but here
    confirmed live as actively MISLEADING, not just slow -- see
    _describe_filter_scope's docstring for the exact incident this
    closes ("what about the devices today" answered a real, correctly-
    scoped-to-hostname-only count as if it were also keyword-scoped,
    which it never was). Building the text ourselves from filter_args/
    labeled_counts means it can never claim a scope broader than what
    was actually queried -- there's no model restatement step left in
    which to invent one."""
    scope = _describe_filter_scope(filter_args)
    scope_text = f"scoped to {scope}" if scope else "for the whole network (no device/vendor/keyword filter applied)"
    if len(labeled_counts) == 1:
        text = f"The count of events {scope_text}, for {labeled_counts[0]['period']}, is {labeled_counts[0]['count']}."
    else:
        breakdown = "; ".join(f"{lc['period']}: {lc['count']}" for lc in labeled_counts)
        text = f"The counts of events {scope_text}, for each period compared: {breakdown}."
    if hostname_resolution_note:
        text += f" ({hostname_resolution_note})"
    if comparison_periods:
        trend = _describe_trend(labeled_counts, comparison_periods)
        if trend:
            text += f" {trend}"
    return text


def _filter_args_for_period_override(
    query: LogAssistantQuery, model_filter_args: dict,
) -> dict:
    """What a deterministic period override (single-period or comparison)
    should actually filter count_events by: the model's own call
    arguments (or, in the tool-less force-resolve path, this turn's
    best-effort attempted_filter_args) -- UNLESS this is a bare follow-up,
    in which case the ENTIRE filter is replaced with just the entity from
    the turn directly before it (see _primary_identifier_from_last_turn).
    A bare follow-up has no topical content of its own, so nothing this
    turn's call guessed -- or an earlier, unrelated turn's leftover filter
    -- can be trusted over the immediately preceding turn's own topic.

    EXCEPT when query.source_ip/query.vendor is set -- an explicit,
    structural filter the user picked in the UI's filter panel for THIS
    request, not text the model or an earlier turn produced. Confirmed as
    a real bug: with the UI's Source IP filter set, a bare "how many
    events today" (4 words, so "bare" by word count despite having real
    topical content) discarded that explicit filter entirely in favor of a
    hostname guessed from an unrelated older turn's text -- happened to be
    the same device here, so the count still came out right, but it would
    silently scope to the WRONG device the moment the UI filter pointed
    somewhere else. An explicit per-request filter always wins over a
    text-inferred one, bare follow-up or not.

    Falls back to model_filter_args unchanged when no last-turn identifier
    is found and no explicit filter is set (nothing better to go on).
    """
    if query.source_ip or query.vendor:
        explicit = dict(model_filter_args)
        if query.source_ip:
            explicit["source_ip"] = query.source_ip
        if query.vendor:
            explicit["vendor"] = query.vendor
        return explicit
    if _is_bare_followup(query.question):
        hint = _primary_identifier_from_last_turn(query.history)
        if hint:
            return {"hostname": hint}
    return model_filter_args


def _primary_identifier_from_last_turn(history: list[ConversationTurn]) -> str | None:
    """For a bare follow-up ("and yesterday?") with no topical content of
    its own, the entity it refers to is whatever the IMMEDIATELY PRECEDING
    turn was about -- not just anything mentioned anywhere earlier in a
    long thread. Confirmed on net-flow as a real bug (Test 7): the thread
    also contained an earlier, unrelated turn about network-wide
    authentication failures; when "and yesterday?" followed a turn about
    one specific device, the model's own tool call carried over a
    `keyword="authentication failure"` filter from that EARLIER topic
    instead of the device from the turn directly before it, and the
    deterministic period override (which only corrects start/end, not
    hostname/keyword/severity/program) executed that stale filter
    verbatim -- a real, grounded count, for entirely the wrong question.
    Scoped to ONLY the last turn (not swept across the whole history as a
    set) so the most recent topic always wins over an older one.
    """
    if not history:
        return None
    last = history[-1]
    for text in (last.answer, last.question):
        for raw_tok in _IDENTIFIER_TOKEN_RE.findall(text):
            tok = _strip_trailing_punctuation(raw_tok)
            if _looks_like_identifier_token(tok):
                return tok
    return None


def _parse_tool_datetime(value) -> datetime | None:
    # Tool call arguments arrive as whatever JSON-ish types the model
    # produces -- str is the documented/expected case, but defending
    # against None/missing/malformed here means one bad argument degrades
    # to "treat as unset" instead of a 500 that kills the whole answer.
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _parse_tool_int(value, default: int) -> int:
    """Confirmed on net-flow: the model sent the literal STRING 'null' for
    an omitted limit argument (not an actually-missing key or JSON null,
    either of which the old `int(value or default)` pattern already
    handled via the falsy/None path) -- a non-empty string isn't falsy, so
    it reached a bare int('null') and raised an unhandled ValueError,
    surfaced to the user as an opaque 502. Any value that doesn't parse as
    an int now degrades to the default instead of crashing the request."""
    if value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_tool_bool(value) -> bool:
    """Confirmed live in this app's own logs (not hypothetical): the model
    routinely sends only_anomalies as the STRING 'false' rather than an
    actual JSON boolean. bool('false') is True in Python -- any non-empty
    string is truthy -- so plain bool(value) was silently inverting the
    filter every time this happened, turning 'no anomaly filter' into
    'anomalies only' with no error or warning anywhere. A real bool passes
    through unchanged; a string is matched case-insensitively against the
    common true/false spellings; anything else (None, missing, a stray
    'null') defaults to False exactly as the old `False` default did."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    return False


# Mirrors web/frontend/src/pages/Logs.tsx's SEVERITY_OPTIONS -- the real,
# fixed set of values the `severity` column actually holds (see
# clickhouse/init.sql). Kept here rather than imported since this is a
# backend service importing from a frontend source file; duplication is
# the lesser evil (flagged in both places' comments pointing at each
# other), not a reason to skip validating against it.
_VALID_SEVERITIES = frozenset({"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"})

# Used by _sanitize_equality_filters to ground a model-supplied severity
# filter against the actual question text -- confirmed live as a real
# fabrication, not a hypothetical one: "for mikrotik only" (no severity
# word anywhere in it) still produced a count_events call with
# severity='crit'. Covers the short syslog-standard spellings and their
# plain-English equivalents someone might actually type ("critical" for
# 'crit', "warn"/"warnings" for 'warning', etc.) -- not every conceivable
# phrasing, just enough that a real, intentional severity mention in the
# question is recognized as grounding its own value.
_SEVERITY_QUESTION_SYNONYMS: dict[str, tuple[str, ...]] = {
    "emerg": ("emerg", "emergency"),
    "alert": ("alert",),
    "crit": ("crit",),
    "err": ("err", "error"),
    "warning": ("warn",),
    "notice": ("notice",),
    "info": ("info",),
    "debug": ("debug",),
}

# Mirrors web/frontend/src/pages/Logs.tsx's ANOMALY_REASON_OPTIONS -- the
# real, fixed set of values the `anomaly_reasons` array column actually
# holds (see ml/anomaly_signals.py). Same duplication trade-off as
# _VALID_SEVERITIES above.
_VALID_ANOMALY_REASONS = (
    "rare_template", "always_severe", "security_content", "severity_spike",
    "volume_spike", "unusual_template_mix", "unusual_transition", "interface_flapping",
)

# History here, briefly: a synonym list once mapped "wireless"/"wifi"/
# "radio" onto interface_flapping too, reasoned from that category's own
# docstring claiming link-layer-agnostic coverage ("covers wired AND
# wireless interface up/down flapping"). Confirmed live this was wrong in
# practice -- interface_flapping's ACTUAL detector (_INTERFACE_SIGNATURES
# in ml/interface_flap_anomaly.py) recognizes exactly one pattern,
# RouterOS's Ethernet-only `ether<N> link up/down`, and nothing wireless at
# all. Routing a wireless-specific question there hid real, directly
# relevant data (program='wireless,debug' events genuinely exist -- see
# _resolve_program_fuzzy) behind an honest-but-unhelpful Ethernet caveat,
# rather than ever letting the model reach for the real data. Now
# deliberately EXCLUDED below (see _is_wireless_specific) -- a question
# naming a wireless-specific link no longer resolves to this category via
# the synonym list at all, even though the plain "flapping"/"interface"
# word-overlap match above still does (so "ethernet flapping" is
# unaffected). This caveat itself stays, for the remaining case where
# interface_flapping IS still the right category (a plain "flapping" or
# "ethernet flapping" question, or an explicit 'reason=interface_flapping'
# call) -- it's still worth disclosing that even a non-wireless-phrased
# question only reflects this one RouterOS Ethernet pattern, not every
# possible interface type. Not fixed by guessing a wireless regex here:
# this project's own stated methodology (see that module's docstring) is
# evidence-based pattern matching against real traffic, and no confirmed
# wireless up/down message format exists in this deployment yet to match
# against.
_INTERFACE_FLAPPING_CAVEAT = (
    "Note: in this deployment, interface_flapping is currently only detected for RouterOS "
    "Ethernet interfaces (the literal 'ether<N> link up/down' message) -- no wireless-specific "
    "up/down signature is implemented yet, so this reflects Ethernet flapping, not a verified "
    "wireless-specific count, regardless of how the question was phrased."
)

# Confirmed live: "top n for today with ethernet flapping" silently answered
# with the all-time cumulative total, completely ignoring "today" -- not a
# bug in the force-resolve logic, but an undisclosed one: anomaly_summary
# has no time-range parameter at all (by design, matching the Anomaly
# Summary page's own semantics -- see its module docstring), so a named
# time period in the question can never actually be honored by this tool,
# whichever path reaches it. Silently answering a DIFFERENT question than
# the one asked is worse than answering the real one with a clear caveat.
_ANOMALY_SUMMARY_ALL_TIME_CAVEAT = (
    "Note: anomaly_summary has no time-scoping -- the number above is a cumulative, all-time "
    "total, not limited to the time period named in the question."
)

# Mirrors _RANKING_MARKERS/_COUNT_INTENT_MARKERS' own phrase-based approach
# (not a bare substring like the original, since-fixed _wants_vendor_grouping)
# -- deliberately built this way from the start for this new tool, rather
# than needing a live incident to discover the same lesson a third time.
#
# Also covers vague, open-ended status phrasing ("what is happening
# today") -- confirmed live as a real, reproduced gap: that exact
# question has no ranking/count/log-rows marker of its own, so
# enforce_count_tool's positive-signal gate only had _is_bare_followup
# (4 words) left to go on, and answered "the count of events for the
# whole network... is 179723" -- technically real, grounded data, but a
# flat total completely misses what was actually asked (a status/
# overview, not a literal count). This is the exact same underlying
# lesson _wants_ranking's own exclusion from that gate already
# established (see enforce_count_tool's own comment) -- a short question
# can still have real, DIFFERENT intent of its own; it's just intent
# this gate was never meant to serve. These phrasings route to the more
# appropriate correlated_incidents tool instead.
_INCIDENT_MARKERS = (
    "incident", "root cause", "what caused", "correlated", "bigger issue", "cascade", "related anomal",
    "what is happening", "what's happening", "whats happening", "what's going on", "whats going on",
    # Proactive coverage (requested directly, not a reactive live-bug fix):
    # the realistic phrasing range an audit/network/telecom engineer or
    # NOC/support analyst would type for the identical "give me a status
    # overview" intent, same precedent as the existing "what's happening"/
    # "what's going on" entries just above (and the same known tension they
    # already carry: this fires ahead of the device-scoped explain-anomaly
    # path too, by existing design, not something new introduced here).
    "any issues", "anything wrong", "is everything ok", "is everything okay",
    "health check", "status check", "any red flags", "anything unusual",
    "flag anything", "any anomalies today", "any problems",
)


def _wants_incidents(question: str) -> bool:
    lowered = question.lower()
    return any(marker in lowered for marker in _INCIDENT_MARKERS)


def _incidents_plain_answer(result: dict) -> str:
    """Builds the final answer directly from a resolved correlated_incidents
    result, bypassing any further model call entirely -- same rationale as
    _anomaly_summary_plain_answer (see its own docstring): once the real,
    grouped data is known, asking the model to restate it adds no
    information and risks the exact fabrication/misrepresentation failure
    modes this file has repeatedly had to guard against after the fact.
    Built this way from the start here instead, since incident_correlation_
    service's own result is only a time-proximity heuristic (see its
    docstring), not verified causation -- the caveat below is included
    unconditionally rather than trusted to a model's memory of a tool note."""
    incidents = result.get("incidents") or []
    if not incidents:
        return (
            "No correlated incident found in this window -- device anomaly activity looked normal for "
            "this time of day, or any anomalies that did happen were isolated to single devices rather "
            "than a cross-device event."
        )
    parts = []
    for i in incidents:
        root = i["root_cause"]
        label = root.get("hostname") or root.get("source_ip")
        device_list = i["devices_affected"]
        # Confirmed live as a real problem, not a hypothetical one: a
        # genuine incident on this deployment can span hundreds of
        # devices (one reported span touched 579) -- spelling out every
        # single hostname made the answer an unreadable wall of text.
        # Capped the same way a UI table would paginate, not silently
        # losing the real total count.
        devices = ", ".join(device_list[:15]) + (f", and {len(device_list) - 15} more" if len(device_list) > 15 else "")
        reasons = ", ".join(i["anomaly_reasons_seen"]) or "unspecified"
        baseline = i.get("baseline_devices_per_bucket")
        peak = i.get("peak_devices_in_a_single_bucket")
        elevation = (
            f"; peak of {peak} distinct devices in a single {incident_correlation_service.BUCKET_MINUTES}-minute "
            f"window vs a normal baseline of ~{baseline} for this scope"
            if baseline is not None and peak is not None else ""
        )
        parts.append(
            f"{i['incident_start']} to {i['incident_end']}: {i['event_count']} events across "
            f"{len(device_list)} devices ({devices}); reasons seen: {reasons}{elevation}; "
            f"earliest/likely-root-cause device: {label}"
        )
    breakdown = " | ".join(parts)
    prefix = (
        f"Found {len(incidents)} correlated incident(s) (periods where distinct-device anomaly activity "
        "was elevated well above normal for that time window): "
    )
    caveat = (
        "(Note: 'root cause' here is only the earliest event in each group -- there is no network "
        "topology data to verify actual causation, so treat it as a reasonable guess, not confirmed.)"
    )
    # ConversationTurn.answer (app/schemas/log_assistant.py) caps a stored
    # answer at 4000 characters, and the frontend resends the whole
    # conversation history -- including this function's own past answers
    # -- on every follow-up question. Confirmed live as a real failure,
    # not hypothetical: an earlier, uncapped version of this answer (579
    # devices spelled out per incident) exceeded that limit, and every
    # subsequent question in that same conversation then failed request
    # validation ("String should have at most 4000 characters") before
    # any of this app's own code ever ran again -- a stuck conversation,
    # not just one ugly answer. MAX_INCIDENTS and the 15-device cap above
    # keep the common case well clear of 4000, but the breakdown is still
    # the only truly unbounded part of this answer (it scales with how
    # many incidents and how many devices/reasons each one has), so it's
    # truncated here with a safe margin -- never the whole answer, so the
    # causation caveat below stays intact and visible even when it is.
    max_breakdown_chars = max(200, 3500 - len(prefix) - len(caveat))
    breakdown = _truncate(breakdown, max_breakdown_chars)
    return f"{prefix}{breakdown}. {caveat}"


def _annotate_resolved_reason(reason: str, note: str | None) -> tuple[str, str | None]:
    if reason == "interface_flapping":
        note = f"{note} {_INTERFACE_FLAPPING_CAVEAT}" if note else _INTERFACE_FLAPPING_CAVEAT
    return reason, note


_ANOMALY_REASON_SYNONYMS: dict[str, tuple[str, ...]] = {
    "interface_flapping": (
        "disconnect", "disconnects", "disconnection", "disconnections",
        "dropout", "dropouts", "drop", "drops", "link down", "goes down", "going down",
        # "wireless"/"wifi"/"radio" deliberately removed (were here briefly --
        # see git history): reasoned from interface_flapping's own docstring
        # claiming link-layer-agnostic coverage, but confirmed live this was
        # actively counterproductive. The real data has genuine wireless
        # activity (program='wireless,debug', e.g. 'wlan1: failed to select
        # network'), invisible to this anomaly category (its one real
        # detector pattern is RouterOS's Ethernet-only 'ether<N> link
        # up/down' -- see ml/interface_flap_anomaly.py), but very much
        # findable via aggregate_events/count_events/search_logs now that
        # _resolve_program_fuzzy exists. Routing a "wireless" question to
        # this category hid real, directly relevant data behind an honest
        # caveat instead of ever letting the model reach for it. The general
        # lesson, not just a wireless-specific one: don't force a topic into
        # one of these 8 fixed categories on an assumption about what it
        # covers -- only word-overlap with the category's OWN name (handled
        # above) or a genuinely synonymous phrase for the same real signal
        # belongs here.
    ),
}

_WIRELESS_SPECIFIC_MARKERS = ("wireless", "wifi", "wi-fi", "radio")


def _is_wireless_specific(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in _WIRELESS_SPECIFIC_MARKERS)


def _resolve_anomaly_reason(value: str) -> tuple[str | None, str | None]:
    """Maps a casual anomaly-type phrase onto the real, fixed anomaly_reason
    category it almost certainly means. Confirmed as a real gap: asked for
    'the top device with ethernet flapping', the model had no way to know
    the actual stored category is 'interface_flapping' -- a category label
    applied by the ML pipeline, not raw text -- so it guessed a free-text
    keyword for search_logs instead, which correctly found nothing since
    that literal phrase was never stored as message text.

    Deliberately does NOT resolve a wireless-specific phrase ('wireless',
    'wifi', 'radio') to interface_flapping -- see _is_wireless_specific's
    call site below. interface_flapping's real detector only recognizes
    RouterOS's Ethernet-only 'ether<N> link up/down' pattern (see
    ml/interface_flap_anomaly.py); a wireless-specific question is better
    answered by aggregate_events/count_events with a `program` filter
    (program values like 'wireless,debug' are real, see
    _resolve_program_fuzzy), not this fixed anomaly category.

    Matches by shared underscore-separated word (so 'flapping' alone
    matches 'interface_flapping') rather than requiring the real value
    verbatim or an exact substring either direction.

    Returns (resolved_reason, note): resolved_reason is the one real
    category matched (None if zero or multiple matched -- never guess
    between several plausible categories); note explains a no-match or
    ambiguous-match case so the model can relay it instead of silently
    giving up or picking one arbitrarily.
    """
    lowered = value.strip().lower()
    if lowered in _VALID_ANOMALY_REASONS:
        return _annotate_resolved_reason(lowered, None)
    words = set(re.findall(r"[a-z]+", lowered))
    # Scored by NUMBER of shared words, not just "any shared word" --
    # confirmed as a real precision gap: 'volume spike' shares the word
    # 'spike' with BOTH 'severity_spike' and 'volume_spike', which a plain
    # any-overlap check reports as a false ambiguity between them, when it
    # unambiguously also shares 'volume' with only one of the two. Only
    # candidates tied at the single highest overlap count are kept, so a
    # clearly-stronger match always wins over a weaker, coincidental one.
    #
    # A shared word is exact OR a >=4-char prefix either direction (plural/
    # verb-form tolerant, e.g. 'flap' <-> 'flapping', 'templates' <->
    # 'template') -- confirmed needed live: 'ethernet flap' (no 'ping')
    # matched NOTHING under exact-only matching and fell through to a
    # generic keyword search for the single word 'down', which -- with no
    # category and no program to scope it -- matched 85,092 unrelated
    # events fleet-wide instead of the real, evidence-based
    # interface_flapping definition (RouterOS's specific 3-downs-in-15-
    # minutes window). The 4-char floor keeps this from over-matching on
    # short, generic word fragments.
    def _word_overlap(category: str) -> int:
        return sum(
            1 for cw in category.split("_")
            if any(
                qw == cw or (len(qw) >= 4 and len(cw) >= 4 and (cw.startswith(qw) or qw.startswith(cw)))
                for qw in words
            )
        )

    scored = [(r, _word_overlap(r)) for r in _VALID_ANOMALY_REASONS]
    scored = [(r, score) for r, score in scored if score > 0]
    best = max((score for _, score in scored), default=0)
    matches = [r for r, score in scored if score == best]
    if len(matches) == 1:
        return _annotate_resolved_reason(
            matches[0], f"'{value}' isn't an exact anomaly category -- matched to the real category '{matches[0]}'."
        )
    if len(matches) > 1:
        return None, (
            f"'{value}' could mean more than one real anomaly category ({', '.join(matches)}) -- "
            "ask the user which one is meant, don't guess."
        )
    # Zero word-overlap matches -- try the curated synonym list before
    # giving up (see _ANOMALY_REASON_SYNONYMS) -- EXCEPT when the text
    # explicitly names a wireless-specific link (wireless/wifi/radio):
    # interface_flapping's only real detector is RouterOS's Ethernet-only
    # 'ether<N> link up/down' (see ml/interface_flap_anomaly.py), so
    # resolving a wireless-specific question to it via the generic
    # disconnect-family synonyms would claim coverage that doesn't exist --
    # confirmed live as actively counterproductive (it hid real wireless
    # data, findable via aggregate_events/count_events now that
    # _resolve_program_fuzzy exists, behind an honest-but-unhelpful
    # Ethernet caveat). A plain 'flapping'/'interface' word-overlap match
    # above is unaffected by this -- "ethernet flapping" or literally
    # "interface flapping" still resolves correctly regardless.
    if _is_wireless_specific(lowered):
        # Confirmed live as a real gap: this error message alone, just
        # listing the 8 valid categories, led the model to conclude it
        # simply couldn't answer the question and stop -- rather than
        # realizing a DIFFERENT tool (not anomaly_summary at all) could.
        # Pointing directly at the real alternative, right at the point of
        # failure, is far more likely to be followed than a general
        # instruction stated once, earlier, in a long system prompt (the
        # same lesson every deterministic override in this file is built
        # on -- but this is a case the deterministic override deliberately
        # does NOT intercept, see _is_wireless_specific's other call site,
        # so the model has to get there on its own with this nudge).
        return None, (
            f"'{value}' isn't a real anomaly category -- there is no wireless-specific category. "
            "Do not retry anomaly_summary with a different wireless-related guess. Instead, call "
            "semantic_search with the original question's wording to find real example wireless log "
            "messages, then use the real `program`/message text those hits contain with "
            "aggregate_events or count_events to get an exact count -- real wireless-tagged log data "
            "exists under the `program` field even though you don't know its exact value yet."
        )
    for reason, synonyms in _ANOMALY_REASON_SYNONYMS.items():
        if any(s in lowered for s in synonyms):
            return _annotate_resolved_reason(
                reason, f"'{value}' isn't an exact anomaly category -- matched to the real category '{reason}' via a known synonym for it."
            )
    return None, (
        f"'{value}' doesn't match any real anomaly category. The only real values are: "
        f"{', '.join(_VALID_ANOMALY_REASONS)}."
    )


# GENERAL "which device/vendor has the most <concept>" resolver, for any
# <concept> that ISN'T one of the 8 fixed anomaly_reason categories --
# superseding an earlier version of this fix that hardcoded exactly one
# such concept (wireless disconnections). That version worked, but only
# for that one exact phrase -- confirmed, live, as not what was actually
# wanted: the whole point was a Log Assistant that can answer "any question
# that can be found in the database" without a new hardcoded bypass for
# every new phrase that trips up the model. "Wireless disconnections" was
# simply the first one found this way; "deauth attacks", "SSL certificate
# errors", or anything else not yet asked are exactly as unresolvable via
# the fixed 8 categories, and none of them should need their own dedicated
# function the way wireless disconnections first did.
#
# This mirrors, in code, the exact manual process used to find the real
# answer for wireless disconnections by hand: (1) find real example
# messages about the concept via semantic_search (embedding similarity, so
# it works even when the question's own wording never appears verbatim in
# any message -- unlike a keyword guess); (2) ask the model ONE short,
# heavily-grounded question -- naming the literal substring real retrieved
# messages share -- not an open-ended tool-routing decision, since this
# model has repeatedly proven unreliable at the latter but a narrow,
# example-grounded extraction is a much easier task; (3) verify that
# substring actually appears in the real messages before trusting it (same
# grounding-check discipline as every other model-derived value in this
# file -- never trusted un-verified); (4) run an authoritative
# aggregate_events COUNT over ALL matching data using that verified
# keyword, plus the hits' majority `program` if one exists (confirmed
# necessary on net-flow: a bare keyword search with no program filter once
# pulled in unrelated non-wireless "disconnected" events from an
# unresolved-hostname IP with 112,182 events, more than 18x the real
# answer -- the same cross-contamination risk applies to any keyword, not
# just that one).
#
# Falls through to the normal tool-calling loop (returns None) at any step
# that doesn't produce a verified result, rather than ever answering with
# an unverified guess -- the caller treats that exactly as if this
# mechanism didn't exist for this question.
_ALL_TIME_START = datetime(1970, 1, 1, tzinfo=timezone.utc)

# Generic question scaffolding words -- stripped before checking whether a
# ranking OR count question names an actual CONCEPT beyond its own
# scaffolding ("which device is most/top/highest/worst", "how many events
# happened" -- both already have correct, working answer paths for the
# no-concept case and need no semantic discovery at all). Deliberately just
# scaffolding words, not any topic -- adding a new topic/concept to the
# database never requires touching this list.
_GENERIC_QUESTION_WORDS = frozenset({
    "most", "top", "which", "who", "whose", "device", "devices", "vendor", "vendors",
    "highest", "worst", "busiest", "active", "noisiest", "the", "a", "an", "is", "for",
    "with", "by", "of", "has", "have", "give", "me", "what", "show", "and", "to", "in", "that",
    "how", "many", "much", "count", "number", "total", "events", "happened", "occur",
    "occurred", "there", "were", "was", "did", "logs",
    # Time-phrase words -- a time reference alone is never the CONCEPT a
    # count/ranking question is about (see _detect_single_period/
    # _detect_comparison_periods, which already handle the time dimension
    # separately); confirmed needed: "how many events happened today"
    # otherwise left "today" as the only remaining word and was wrongly
    # treated as naming a real concept to run semantic discovery for.
    "today", "yesterday", "tomorrow", "week", "month", "year", "this", "last", "next", "ago",
    # Filler/intensifier words -- confirmed live as a real, user-facing
    # regression: "which device is busiest right now" left "right" as the
    # only remaining word after stripping ranking scaffolding (it's 5
    # letters, over the len>=4 floor, and names no real concept at all),
    # wrongly routing an everyday, already-correctly-handled question
    # ("which device is busiest" -> list_devices) into the slow
    # semantic-search discovery path instead -- the request timed out.
    # These words pad a question without ever naming its actual topic.
    "right", "now", "currently", "presently", "actually", "really", "just",
    "simply", "basically", "immediately", "still", "please", "overall",
    # Confirmed live as a real, not theoretical, gap: "for the same device"
    # (a follow-up meant to re-scope the PREVIOUS turn's request to the
    # currently-filtered device, nothing more) left "same" as the sole
    # surviving word -- a real dictionary word, long enough to pass the
    # len>=4 floor, but naming no topic of its own. Being wrongly treated
    # as a real concept blocked this question from ever being recognized
    # as the topic-less bare follow-up it actually is (see
    # _resolve_log_listing_date_filter's own bare-follow-up inheritance,
    # which depends on _extract_concept being empty to even consider
    # inheriting from the previous turn). Same story for "before"/"after"/
    # "date"/"dates": "give me the logs before 20-11-2026" left "before" as
    # the only survivor, which _discover_concept_keyword then ran a
    # semantic search on as if it were a real topic -- it isn't one, it's a
    # date-range qualifier (see _resolve_log_listing_date_filter, which
    # parses it properly instead).
    "same", "before", "after", "date", "dates",
})


def _extract_concept(question: str) -> str | None:
    # len(w) >= 4 excludes short filler/typos ("ist", "any", "did") from
    # counting as a concept -- confirmed needed: a garbled bare follow-up
    # like "ist the top" after an UNRELATED prior turn would otherwise still
    # look like it names a (nonsense) concept of its own, triggering a
    # wasted semantic_search + extraction round-trip before falling through
    # to the normal loop anyway. Every real concept word seen so far
    # (wireless, disconnections, deauth, attacks, volume) is comfortably
    # longer than this.
    words = re.findall(r"[a-z']+", question.lower())
    remaining = [w for w in words if w not in _GENERIC_QUESTION_WORDS and len(w) >= 4]
    return " ".join(remaining) if remaining else None


def _unresolved_ranking_concept(question: str, history: list["ConversationTurn"] | None = None) -> str | None:
    """Returns the effective question text to run concept discovery against
    (see _resolve_concept_ranking), or None if this question doesn't need
    it -- either because it isn't a ranking question, because
    _detect_anomaly_reason already resolved it to one of the 8 fixed
    categories (that path is already correct and doesn't need semantic
    discovery), or because stripping generic scaffolding words leaves
    nothing (a plain "which device is busiest" with no concept of its own,
    correctly left to list_devices).

    The CURRENT question's own text is checked FIRST, before any
    bare-follow-up inheritance -- confirmed live as necessary, not just
    theoretical: "top device with ethernet flap" is a genuine, substantive,
    self-contained question, but it happens to be exactly 5 words, which
    satisfies _is_bare_followup's own word-count threshold. Checking
    inheritance first would have let a real question's own topic
    ("ethernet flap") be silently discarded in favor of stale context from
    an unrelated earlier turn (confirmed live: it answered with the
    PREVIOUS turn's wireless-disconnections ranking instead). A real
    concept extracted from the current text always wins; only when the
    current text yields NOTHING on its own (see _extract_concept's own
    len>=4 filter, which is what actually keeps a garbled follow-up like
    "ist the top" from wrongly counting as having a concept of its own) does
    this fall back to the previous turn -- same as _detect_anomaly_reason's
    own bare-followup handling, which also inherits unconditionally rather
    than requiring the short follow-up text to re-state the ranking/count
    language itself (confirmed needed too: "nd the vendor" carries no
    ranking marker of its own, only "which vendor has the most wireless
    disconnections" two turns back does). Only looks at the immediately
    preceding turn, same "last turn only" scoping throughout this file.

    Inheritance additionally requires _extract_concept(question) to be
    EMPTY, not just _is_bare_followup -- confirmed live as a second,
    distinct regression from the same root cause: "how many wireless
    disconnections happened" is also exactly 5 words (so _is_bare_followup
    alone would call it a follow-up), isn't ranking-shaped itself
    (_wants_ranking is False, so the branch above never matches), and so
    was falling straight into blind inheritance -- answering a plain COUNT
    question with the unrelated PREVIOUS turn's ranking result entirely.
    Word count alone was never a reliable signal that a question has "no
    content of its own"; requiring its own concept-extraction to also come
    up empty is what actually distinguishes a true contentless follow-up
    ("ist the top", "nd the vendor") from a short but fully self-contained
    question that simply isn't shaped like a ranking.

    When the bare follow-up itself already carries a ranking marker (e.g.
    "which vendor?"), the topic is inherited directly from the previous
    turn's own text rather than recursing the whole function on it --
    confirmed live as a real, reproduced gap: "which vendor?" right after
    "how many mimosa devices with wireless disconnections you have" (a
    COUNT question, not ranking-shaped at all) recursed into
    _unresolved_ranking_concept on that previous text, which correctly
    found no ranking marker there and returned None -- discarding the
    CURRENT question's own unambiguous "which vendor" ranking intent
    entirely, and the count path's own bare-followup inheritance then
    answered with the exact same count as before, never addressing
    "vendor" at all. The ranking intent is already established by the
    CURRENT text; only the topic is missing, so only the topic needs
    inheriting, regardless of whether the PREVIOUS turn was itself
    ranking-shaped -- the plain recursive fallback below still handles
    the opposite case ("nd the vendor", no ranking marker of its own,
    after a turn that WAS ranking-shaped)."""
    if (
        _wants_ranking(question)
        and _detect_anomaly_reason(question, history) is None
        and _extract_concept(question)
    ):
        return question
    if history and _is_bare_followup(question) and not _extract_concept(question):
        # The previous turn must ITSELF be count- or ranking-shaped, not
        # just "has some non-generic-looking words" -- confirmed needed:
        # without this, "which vendor?" after a plain "hello there" would
        # have inherited "hello there" as if it were a real concept
        # (neither word is in _GENERIC_QUESTION_WORDS, so bare
        # _extract_concept truthiness alone isn't a strong enough
        # signal that the previous turn was actually a topic worth
        # inheriting).
        prev = history[-1].question
        if (
            _wants_ranking(question)
            and (_wants_count(prev) or _wants_ranking(prev))
            and _extract_concept(prev)
        ):
            return prev
        return _unresolved_ranking_concept(prev)
    return None


def _unresolved_count_concept(question: str, history: list["ConversationTurn"] | None = None) -> str | None:
    """Same idea as _unresolved_ranking_concept (see its docstring for why
    the current question's own text is checked before any bare-follow-up
    inheritance), generalized to a plain 'how many <concept> happened'
    question instead of a ranking one -- covers the next most common
    question shape this Log Assistant gets after ranking, reusing the
    identical discovery machinery (_resolve_concept_count below) rather
    than a new bypass. Mutually exclusive with the ranking path by
    construction (requires _wants_count and NOT _wants_ranking) -- a
    question combining both language forms is rare and, if it happens, is
    better served by the ranking path, which runs first in ask().

    Checks _resolve_anomaly_reason directly rather than going through
    _detect_anomaly_reason -- that helper only ever resolves a RANKING-
    shaped question (it's gated on _wants_ranking internally), so "how many
    events for interface flapping" would otherwise slip past it undetected
    and get a keyword-search count instead of the real
    anomaly_reason-tagged one -- a materially different, and likely wrong,
    number for a category with a real evidence-based detector (e.g.
    interface_flapping's 3-down-transitions-in-15-minutes window, which a
    plain 'link'/'flapping' keyword match would not reproduce).

    Inheritance additionally requires _extract_concept(question) to be
    EMPTY, not just _is_bare_followup -- see _unresolved_ranking_concept's
    docstring for the confirmed live regression this closes (a 5-word,
    fully self-contained question is not "contentless" just because it's
    short).

    Same fix as _unresolved_ranking_concept's for the symmetric gap: when
    the bare follow-up itself already carries count language ("how many
    now?" right after a RANKING turn, not a count-shaped one), the topic
    is inherited directly from the previous turn's text instead of
    recursing the whole function on it, which would otherwise find no
    count marker there and give up -- even though the current text's own
    wording already established that a count is wanted."""
    if (
        _wants_count(question)
        and not _wants_ranking(question)
        and _resolve_anomaly_reason(question)[0] is None
        and _extract_concept(question)
    ):
        return question
    if history and _is_bare_followup(question) and not _extract_concept(question):
        # See _unresolved_ranking_concept's identical guard: the previous
        # turn must itself be count- or ranking-shaped, not just "has
        # some non-generic-looking words" (a plain greeting would
        # otherwise false-positive as an inheritable concept).
        prev = history[-1].question
        if (
            _wants_count(question) and not _wants_ranking(question)
            and (_wants_count(prev) or _wants_ranking(prev))
            and _extract_concept(prev)
        ):
            return prev
        return _unresolved_count_concept(prev)
    return None


def _unresolved_listing_concept(question: str, history: list["ConversationTurn"] | None = None) -> str | None:
    """Third sibling to _unresolved_ranking_concept/_unresolved_count_concept
    (see the former's docstring for the shared reasoning on checking the
    current question's text before any bare-follow-up inheritance): covers
    a plain "what are/were the recent <concept>" listing request -- wants
    the actual matching log ROWS back, not a ranking or a bare count.

    Confirmed live as a real, distinct gap from both of those: "what are
    the recent authentication failures" has the model call search_logs
    with a literal keyword guess ('authentication failure', singular) that
    never matches the real stored wording ('authentication ... failed'),
    the exact same "prompting/guessing alone isn't reliable" failure mode
    _resolve_concept_ranking/_resolve_concept_count already close for their
    own question shapes via verified semantic-search keyword discovery --
    just not yet extended to this third shape.

    Gated on _wants_log_rows (now also covering "what are"/"what were",
    see _LOG_ROWS_MARKERS) and explicitly excluding ranking/count/incidents
    shapes (each already has its own, more specific resolver) and the 8
    fixed anomaly_reason categories (already correctly handled via
    anomaly_summary, not a keyword search)."""
    if (
        _wants_log_rows(question)
        and not _wants_ranking(question)
        and not _wants_count(question)
        and not _wants_incidents(question)
        and _resolve_anomaly_reason(question)[0] is None
        and _extract_concept(question)
    ):
        return question
    if history and _is_bare_followup(question) and not _extract_concept(question):
        # Same guard as the other two: the previous turn must itself be a
        # count/ranking/listing-shaped topic, not just "has some non-
        # generic-looking words".
        prev = history[-1].question
        if (
            _wants_log_rows(question) and not _wants_ranking(question) and not _wants_count(question)
            and (_wants_log_rows(prev) or _wants_count(prev) or _wants_ranking(prev))
            and _extract_concept(prev)
        ):
            return prev
        return _unresolved_listing_concept(prev)
    return None


def _significant_programs(hits: list[LogHit], min_fraction: float = 0.2, max_programs: int = 3) -> list[str]:
    """Programs the retrieved hits meaningfully agree the concept lives
    under -- deliberately not just the single top ("majority") one.
    Confirmed live as a real, not theoretical, gap: for the IDENTICAL
    concept ("wireless disconnections"), a strict majority-of-hits program
    picked 'wireless,info' on one call and an unrelated-looking
    'Mimosa_C5x' on the very next -- ordinary variance in which hits a
    hybrid/embedding search happens to retrieve, not a code bug -- and
    whichever program lost out was silently discarded even though its
    events were just as real, producing a confidently wrong zero count the
    second time. Real wireless hardware from different vendors can
    legitimately tag the same kind of event under different `program`
    values (this deployment alone has at least 'wireless,info' and
    apparently 'Mimosa_C5x'), so querying every program the sample
    meaningfully supports -- not betting everything on a single plurality
    -- is the correct fix, not a tighter threshold on the same flawed
    single-value approach. Returns [] (meaning "don't filter by program at
    all") only when hits carry no program info whatsoever."""
    programs = [h.program for h in hits if h.program]
    if not programs:
        return []
    counts = Counter(programs)
    total = len(programs)
    return [p for p, c in counts.most_common(max_programs) if c / total >= min_fraction]


# Generic log-message scaffolding -- shared by almost every wireless/network
# message regardless of its actual event type, so none of these identify a
# CONCEPT on their own and would only dilute the candidate list below.
_GENERIC_MESSAGE_WORDS = frozenset({
    "wlan", "wlan1", "wlan2", "info", "debug", "warning", "error", "notice", "the", "and",
    "for", "with", "from", "data", "device", "unknown", "that", "this", "received", "link",
    "sent", "send", "message", "event",
    # Schema/metadata field names -- defense in depth alongside searching
    # with the extracted concept (_discover_concept_keyword) rather than
    # the raw question: confirmed live that "vendor" won as the sole
    # candidate for a "which vendor..." question when a few retrieved
    # messages happened to contain it literally (e.g. real device/vendor
    # description text), even though it identifies no event type at all.
    "vendor", "hostname", "severity", "program", "category", "source", "anomaly",
})


def _candidate_concept_tokens(messages: list[str], min_count: int) -> list[str]:
    """Literal words shared across at least `min_count` of the sample
    messages -- deterministic, no model involved. This is what actually
    distinguishes the DOMINANT event type in the sample from a rare one:
    confirmed live, a free-form extraction validated against just ONE
    sample message picked 'disabling' -- a real but minority message buried
    among mostly '...disconnected...' hits -- over the actual dominant
    pattern, undercounting the real answer by roughly 700x (9 vs. the real
    6,178). Restricting the model's later choice to only words already
    cross-confirmed across several real messages (not letting it freely
    generate/copy from any single one) closes that gap by construction.
    MAC addresses, IPs, and pure numbers are naturally excluded by the
    length->=4-letters-only pattern, not because they're explicitly
    blocked."""
    counts: Counter = Counter()
    for message in messages:
        words = {w.lower() for w in re.findall(r"[A-Za-z][A-Za-z']{3,}", message)}
        for w in words - _GENERIC_MESSAGE_WORDS:
            counts[w] += 1
    return [w for w, c in counts.most_common() if c >= min_count]


async def _choose_concept_keyword(concept_question: str, candidates: list[str], sample_messages: list[str]) -> str | None:
    """The one, narrow, heavily-constrained model call this mechanism makes
    -- deliberately NOT a tool-routing decision (this model's confirmed
    failure mode all session) and NOT open-ended free-text extraction
    either (see _candidate_concept_tokens' docstring for why that alone
    once picked a rare, wrong word). The model's only job here is to pick
    the best-fitting entry from a short list of words ALREADY confirmed to
    recur across multiple real messages -- a much narrower, easier task,
    and the validation below rejects anything that isn't literally one of
    those pre-vetted candidates."""
    prompt = (
        "A question about network log events, and a list of CANDIDATE words that each appear "
        "repeatedly across real log messages related to it, are below. Reply with ONLY the single "
        "candidate word that best identifies this type of event -- copy it EXACTLY as listed, no "
        "other text. If none of the candidates fit the question, reply with exactly: NONE\n\n"
        f"Question: {concept_question}\n\nCandidates: {', '.join(candidates)}\n\n"
        "Example messages, for context only:\n"
        + "\n".join(f"- {_truncate(m, 200)}" for m in sample_messages)
    )
    try:
        body = await asyncio.to_thread(
            _post_chat_sync,
            f"{settings.ollama_url}/api/chat",
            {
                "model": settings.ollama_chat_model,
                "messages": [{"role": "user", "content": prompt}],
                "stream": False,
                "options": {"num_predict": 16, "num_thread": settings.ollama_chat_num_thread},
            },
            settings.ollama_timeout_seconds,
        )
    except Exception:
        log.exception("Concept-ranking keyword choice call failed -- falling back to the normal agent loop")
        return None
    raw = (body.get("message", {}).get("content") or "").strip().strip("'\"").strip().lower()
    if not raw or raw == "none":
        return None
    # Never trust the choice un-verified -- same grounding discipline as
    # every other model-derived value in this file. Only an EXACT match to
    # one of the pre-vetted candidates is accepted, not a substring/fuzzy
    # match -- a model padding its answer with extra words should fail
    # closed (fall through to the normal loop), not be guessed at.
    return raw if raw in candidates else None


async def _discover_concept_keyword(
    os_client: OpenSearch, ch_client, concept_question: str, source_ip: str | None = None,
) -> tuple[str, list[str]] | None:
    """The shared discovery step behind both _resolve_concept_ranking and
    _resolve_concept_count: semantic_search for real examples, reduce to
    candidates that actually recur, then a narrow constrained choice if
    there's more than one. Returns (keyword, significant_programs -- see
    _significant_programs, [] meaning "no program filter"), or None if any
    step fails to produce a verified result.

    Searches with the EXTRACTED concept (_extract_concept), not the raw
    question text -- confirmed live as a real, serious gap: semantic_search
    is a HYBRID query (see its own docstring/_build_query), so its BM25
    clause literally matches the full question text against the message
    field, not just its embedding. Passing "which vendor has the most
    deauth attacks" verbatim let messages that merely contain the generic
    scaffolding word "vendor" outscore genuinely relevant ones, and
    "vendor" then won as the sole dominant candidate -- answering with a
    nonsense keyword scored by its own search prompt's wording, not the
    actual concept asked about. Stripping to "deauth attacks" first keeps
    both the embedding and the BM25 clause focused on the real topic.

    Also strips any REAL vendor NAME mentioned in the question (fetched
    dynamically from log_search_service.get_filter_options, the same
    "no hardcoded enum" approach _resolve_program_fuzzy already uses for
    program values -- there's no fixed list of vendors to hardcode
    against) before extracting the concept. Confirmed live as a second,
    distinct instance of the exact same gap the paragraph above already
    closed for the generic word "vendor" itself: "top n devices with
    wireless disconnections vendor mikrotik and mimosa" discovered
    keyword='wireless' (zero real matches, a dead end) where the
    otherwise-identical "top device with wireless disconnections" (no
    vendor clause) reliably discovers keyword='disconnected' (real,
    substantial data). _GENERIC_QUESTION_WORDS already strips "vendor"
    itself, but "mikrotik"/"mimosa" are real words in this dataset's own
    vocabulary, not generic scaffolding -- they survived into the BM25
    search phrase and skewed retrieval toward a narrower, differently-
    worded sample, changing which candidate looked dominant. Note this
    does NOT make the ranking/count itself vendor-scoped on its own --
    _resolve_concept_ranking/_resolve_concept_count now DO apply a real
    vendor NAME as an actual filter (see their own docstrings), but that's
    a separate step from what this function does: this one only keeps a
    known entity name from corrupting keyword discovery in the first
    place.

    A real vendor NAME is only stripped from the SEARCH PHRASE, not from
    the final CANDIDATE pool below -- a distinction that matters for the
    sibling fix this function also makes (see the next paragraph): a
    vendor name is rarely also the natural word for describing a concept,
    so removing it from what's searched is safe. Note this does NOT make
    the ranking/count itself vendor-scoped on its own -- _resolve_concept_
    ranking/_resolve_concept_count now DO apply a real vendor NAME as an
    actual filter (see their own docstrings), but that's a separate step
    from what this function does: this one only keeps a known entity name
    from corrupting keyword discovery in the first place.

    Also excludes any CANDIDATE keyword that's a case-insensitive
    SUBSTRING of a real PROGRAM value (log_search_service.
    get_filter_options again) -- confirmed live as a related, but
    importantly DIFFERENT-shaped gap: "how many mimosa devices with
    wireless disconnections" discovered keyword='mimosa' (zero real
    matches) because "mimosa" isn't a real `vendor` value in this
    dataset at all -- Mimosa-brand devices are tagged via program=
    'Mimosa_C5x', not a vendor column value -- so the vendor-name
    stripping above never touched it. This exclusion is applied to the
    CANDIDATE POOL, not the search phrase, deliberately: an earlier
    version of this fix stripped substring-matching words from the
    search phrase the same way vendor names are, but "wireless" is
    ALSO a substring of the real program value "wireless,info" --
    stripping it would have thrown away a genuinely useful, correct
    topic word for the ALREADY-WORKING "wireless disconnections" case
    just to keep an unrelated brand name's fragment out, trading a
    confirmed-working case for a different one. Filtering candidates
    AFTER retrieval costs nothing on the already-proven-good cases
    (their real candidate, e.g. 'disconnected', never matches a program
    value anyway) while still refusing to let "mimosa" win regardless of
    how often it recurs in the retrieved sample's own message text."""
    real_vendors = await _real_vendor_names(ch_client)
    vendor_words = {v.lower() for v in real_vendors}
    question_for_search = concept_question
    if vendor_words:
        kept = [w for w in concept_question.split() if w.strip(".,!?;:").lower() not in vendor_words]
        if kept:
            question_for_search = " ".join(kept)
    search_phrase = _extract_concept(question_for_search) or _extract_concept(concept_question) or concept_question
    try:
        # source_ip threaded through when the conversation already has an
        # active device filter (see _resolve_concept_count/_resolve_concept_
        # listing's own callers) -- confirmed needed, not just tidy: without
        # it, discovery searches the WHOLE fleet's messages regardless of
        # which device the user is actually asking about, so the keyword it
        # settles on can be real and recurring fleet-wide while being
        # completely absent from the filtered device's own logs (e.g.
        # "sntp" winning for a question asked about one specific device
        # that never logged anything SNTP-related in the window in
        # question). Deliberately NOT applied to _resolve_concept_ranking's
        # own call to this function -- ranking groups BY hostname/vendor,
        # so scoping discovery to one fixed device first would be
        # self-defeating for the very dimension it's trying to rank.
        hits = await semantic_search(
            os_client, LogAssistantQuery(question=search_phrase[:1000], source_ip=source_ip, limit=15),
        )
    except Exception:
        log.exception("Concept discovery semantic_search failed -- falling back to the normal agent loop")
        return None
    if not hits:
        return None

    sample_messages = [h.message for h in hits if h.message][:15]
    if not sample_messages:
        return None

    # Requires a word to recur across roughly a third of the sample (at
    # least 2 either way) before it's even offered as a candidate -- a
    # word seen only once is exactly the "rare minority message" failure
    # this whole mechanism exists to avoid trusting.
    min_count = max(2, (len(sample_messages) + 2) // 3)
    candidates = _candidate_concept_tokens(sample_messages, min_count)
    if not candidates:
        return None
    # Never let a known vendor/program-fragment win as the actual keyword
    # -- see this function's own docstring for why this is a candidate-
    # pool filter, not a search-phrase one. Falls back to the unfiltered
    # candidates if filtering would discard every single one (nothing
    # real left to offer is worse than risking an entity-name keyword).
    program_values = await _real_program_names(ch_client)

    def _is_known_entity(word: str) -> bool:
        lowered = word.lower()
        if lowered in vendor_words:
            return True
        return len(lowered) >= 3 and any(lowered in p.lower() for p in program_values)

    candidates = [c for c in candidates if not _is_known_entity(c)] or candidates
    # Confirmed live: "what are the recent authentication failures"
    # discovered keyword='login' -- a word shared across BOTH
    # authentication successes AND failures in the retrieved sample,
    # capturing none of the "failure" distinction the question was
    # actually about. The retrieved sample for an "authentication"-shaped
    # question is inherently mixed (successes and failures both mention
    # "login"/"authentication"), so raw frequency across it is not a
    # reliable signal of which candidate the question actually means --
    # and _choose_concept_keyword's free model choice had no reliable way
    # to prefer the more specific, correct one over the more frequent,
    # generic one (the same "prompting/open-ended judgment isn't reliable"
    # lesson this whole file keeps relearning). A candidate sharing a
    # meaningful word-stem with a word literally IN THE QUESTION (e.g.
    # 'failed' sharing 'fail' with the question's own 'failures') is far
    # stronger, deterministic evidence of relevance -- narrow to those
    # first, same "filter the candidate pool, fall back to unfiltered if
    # that would discard everything" discipline _is_known_entity already
    # uses just above.
    question_stems = {w[:4] for w in re.findall(r"[a-z]+", concept_question.lower()) if len(w) >= 4}
    stem_matched = [c for c in candidates if c[:4] in question_stems]
    if not stem_matched:
        # Confirmed live, a SECOND time, with the stem-match fix above
        # already deployed: "what are the recent authentication failures"
        # still discovered keyword='login'. Root cause one layer deeper
        # than the fix above reaches: 'failed'/'authentication' from the
        # real PPTP-style failure messages never became CANDIDATES at all
        # -- _significant_programs' own threshold for "this program is
        # significant enough to include" (>=20% of the sample) is looser
        # than min_count's threshold for "this word is frequent enough to
        # even be offered" (~33% of the sample), so a real, significant-
        # but-minority program's own distinctive vocabulary can be
        # excluded from candidacy entirely while that very program is
        # still being queried. The stem-match filter above can only narrow
        # what's already offered -- it can't rescue a word that was never
        # a candidate. Re-extracted at this function's own documented
        # floor (min_count=2 -- still "recurs at least twice", the exact
        # safety the stricter threshold exists for, not a single rare
        # message) specifically to recover a stem-matched word a real
        # minority program supports, without lowering the bar for every
        # OTHER, non-question-matching candidate too.
        low_bar_candidates = _candidate_concept_tokens(sample_messages, min_count=2)
        low_bar_candidates = [c for c in low_bar_candidates if not _is_known_entity(c)] or low_bar_candidates
        stem_matched = [c for c in low_bar_candidates if c[:4] in question_stems]
    candidates = stem_matched or candidates
    # A single clearly-dominant candidate needs no model call at all --
    # faster and strictly more reliable than asking the model to confirm
    # the only option.
    keyword = candidates[0] if len(candidates) == 1 else await _choose_concept_keyword(concept_question, candidates, sample_messages)
    # Confirmed live, twice, that this mechanism can still land on an
    # overly generic keyword ('login', then 'user') for a mixed-intent
    # question even with both stem-match fixes above in place -- diagnosed
    # each time from the final FORCE-RESOLVED log line alone, which only
    # ever shows the WINNING keyword, never the candidate pool or sample
    # composition that produced it. Logged at INFO (basicConfig's level,
    # see app/main.py -- DEBUG would be silently dropped) so a third
    # occurrence can be diagnosed directly from real data instead of
    # reasoning backward from the final answer alone.
    log.info(
        "_discover_concept_keyword: sample programs=%r final candidates=%r stem_matched=%r -> keyword=%r",
        Counter(h.program for h in hits).most_common(), candidates, bool(stem_matched), keyword,
    )
    if not keyword:
        return None
    programs = _significant_programs(hits)
    # Confirmed live: "what are the recent authentication failures" added
    # 'CSCOacs_Passed_Authentications' to the query purely because the
    # question's own generic topic word "authentication" is a substring of
    # that unrelated program's descriptive name (_programs_mentioned_in's
    # plain substring match, built for a DIFFERENT case -- see its own
    # docstring) -- confirmed via the diagnostic log just above that ZERO
    # of the 15 real retrieved hits were actually from it (sample
    # programs=[('pptp,ppp,error', 9), ...], no ACS program present at
    # all). Merging it in anyway let its own much higher event volume
    # swamp the rare, highly-relevant pptp,ppp,error rows once
    # _resolve_concept_listing pools and re-sorts by recency across every
    # queried program -- a "most recent" answer dominated by unrelated
    # ACS "succeeded" rows regardless of which keyword won. Unlike the
    # original "mimosa" case this mechanism exists for (semantic discovery
    # found no clear program of its own at all, so trusting a textual
    # mention was the only real signal available), a mention that
    # contradicts a program the DATA itself already clearly, confidently
    # pointed to (>=50% of the sample) is coincidental vocabulary overlap,
    # not evidence -- reject only an explicit match with literally ZERO
    # supporting hits in the sample when that's the case; still merged in
    # unconditionally whenever semantic evidence is weak/absent, exactly
    # as before.
    explicit_programs = _programs_mentioned_in(concept_question, await _real_program_names(ch_client))
    if explicit_programs:
        hit_program_counts = Counter(h.program for h in hits if h.program)
        total_hits = sum(hit_program_counts.values())
        has_dominant_alternative = any(
            c / total_hits >= 0.5 and p not in explicit_programs
            for p, c in hit_program_counts.items()
        ) if total_hits else False
        if has_dominant_alternative:
            explicit_programs = [p for p in explicit_programs if hit_program_counts.get(p)]
    programs = list(dict.fromkeys(programs + explicit_programs))
    return keyword, programs


async def _real_vendor_names(ch_client) -> list[str]:
    """The real, current vendor list (log_search_service.get_filter_options)
    -- fetched dynamically rather than hardcoded, the same "no fixed enum"
    approach already used for program values (_resolve_program_fuzzy) and
    for stripping vendor names out of concept-keyword discovery
    (_discover_concept_keyword). Returns [] on failure (logged) rather than
    raising, so a transient ClickHouse hiccup degrades callers to "no
    vendor filter" instead of breaking the whole request."""
    try:
        options = await asyncio.to_thread(log_search_service.get_filter_options, ch_client)
        return [v for v in options.vendors if v]
    except Exception:
        log.exception("Vendor lookup failed -- continuing with no vendor filter")
        return []


def _vendors_mentioned_in(question: str, known_vendors: list[str]) -> list[str]:
    """Which of the REAL, current vendor names (see _real_vendor_names) are
    actually named in this question -- e.g. "...vendor mikrotik and
    mimosa" -> ['mikrotik', 'mimosa']. Word-based (not substring), so a
    vendor name that happens to be a substring of an unrelated word in the
    question doesn't false-positive. Excludes _PLACEHOLDER_STRINGS even
    though "unknown" is itself a real, stored vendor value in this
    dataset (the fallback for an unidentified device) -- nobody types
    "unknown" INTENDING to filter by that vendor, so treating a question
    that happens to contain the word "unknown" for some unrelated reason
    as a vendor filter would be a false positive, the same reasoning
    _PLACEHOLDER_STRINGS already encodes everywhere else it's used."""
    words = {w.strip(".,!?;:").lower() for w in question.split()}
    return [v for v in known_vendors if v.lower() not in _PLACEHOLDER_STRINGS and v.lower() in words]


async def _real_program_names(ch_client) -> list[str]:
    """The real, current program list (log_search_service.
    get_filter_options) -- same dynamic, no-hardcoded-enum approach as
    _real_vendor_names, and the same underlying data _resolve_program_fuzzy
    already queries. Returns [] on failure (logged)."""
    try:
        options = await asyncio.to_thread(log_search_service.get_filter_options, ch_client)
        return [p for p in options.programs if p]
    except Exception:
        log.exception("Program lookup failed -- continuing with no explicit program match")
        return []


def _programs_mentioned_in(question: str, known_programs: list[str]) -> list[str]:
    """Which of the REAL, current program values (see _real_program_names)
    this question names a FRAGMENT of -- e.g. "mimosa" -> ['Mimosa_C5x'].
    Substring, not exact-word, matching: program values are often
    compound, vendor-derived strings ('Mimosa_C5x', 'wireless,info'), so a
    plain word a person would actually type is naturally a fragment of
    the real value rather than an exact match (the same reasoning
    _resolve_program_fuzzy's own substring matching already uses).
    Candidate words come from _extract_concept (same generic-word/length
    filtering used for keyword discovery), not a raw split, so short or
    scaffolding words can't accidentally substring-match an unrelated
    program value. Confirmed live as a real gap: "how many mimosa devices
    with wireless disconnections" has no real `vendor` named 'mimosa' at
    all (Mimosa-brand devices are tagged via program='Mimosa_C5x', not a
    vendor column value), so nothing scoped the query to that real data
    source even though the question's own wording names a fragment of
    it."""
    candidate_words = (_extract_concept(question) or "").split()
    if not candidate_words:
        return []
    return [p for p in known_programs if any(w in p.lower() for w in candidate_words)]


async def _resolve_concept_ranking(
    os_client: OpenSearch, ch_client, concept_question: str, is_vendor: bool, start: datetime, end: datetime,
) -> dict | None:
    discovered = await _discover_concept_keyword(os_client, ch_client, concept_question)
    if not discovered:
        return None
    keyword, programs = discovered
    # Confirmed live: "top n devices with wireless disconnections vendor
    # mikrotik and mimosa" previously had no way to actually SCOPE the
    # ranking to those vendors at all -- b96f7af only stopped their names
    # from corrupting keyword discovery, it never turned them into a
    # filter. A real vendor named in the question is now applied as one,
    # the same per-dimension-value, sequential-calls-then-merge pattern
    # _significant_programs already uses for programs (one call per
    # (program, vendor) pair rather than a single filtered call, so a
    # program/vendor combination that only ranks highly once ITS OWN
    # events are counted isn't silently lost the way a single combined
    # query with the wrong assumptions could lose it).
    vendors = _vendors_mentioned_in(concept_question, await _real_vendor_names(ch_client))
    # An explicitly-named program fragment (e.g. "mimosa" -> 'Mimosa_C5x')
    # is already merged into `programs` by _discover_concept_keyword
    # itself -- see its own docstring/comment for why that merge now also
    # guards against a coincidental vocabulary match (a generic topic word
    # substring-matching an unrelated, zero-evidence program's name)
    # overriding data the sample already clearly pointed elsewhere.
    group_key = "vendor" if is_vendor else "hostname"
    # One call PER significant program (never a single filtered call) --
    # see _significant_programs' docstring for the confirmed live incident
    # this closes: discarding every program but one real contributor
    # silently loses real events, not just a formatting nicety. A wide
    # per-call limit (the service's own max) means merging afterward
    # doesn't lose a group that would only rank highly once its counts
    # across programs are combined; final truncation happens after the
    # merge, not before it.
    #
    # Sequential, not asyncio.gather -- confirmed live (500, "Attempt to
    # execute concurrent queries within the same session"): clickhouse_
    # connect's Client raises a ProgrammingError when two queries run
    # concurrently on the SAME client instance, even each wrapped in its
    # own to_thread (see the identical, pre-existing lesson at this same
    # ch_client's other concurrent-use site in _execute_tool). Every
    # program here shares this one ch_client, so they must run one at a
    # time regardless of how harmless concurrent reads might look.
    # Confirmed live as a real, confirmed gap, not a hypothetical one:
    # "top 10 devices with wireless disconnections today" silently ignored
    # "today" entirely and answered with all-time cumulative totals (the
    # answer text even said so -- "(cumulative, all-time)" -- truthfully
    # describing the wrong thing it did). This function previously had no
    # start/end parameters at all, unlike its sibling _resolve_concept_
    # count, which already threaded a detected single period through
    # correctly. start/end are now real caller-supplied bounds (ask()
    # passes _detect_single_period's result when the question names one,
    # _ALL_TIME_START/now otherwise) instead of a hardcoded all-time range.
    per_call_rows = [
        await asyncio.to_thread(
            log_search_service.aggregate_events, ch_client, group_by=[group_key], keyword=keyword,
            program=p, vendor=v, start=start, end=end, limit=log_search_service.AGGREGATE_MAX_LIMIT,
        )
        for p in (programs or [None])
        for v in (vendors or [None])
    ]
    totals: dict[str, int] = {}
    for rows in per_call_rows:
        for row in rows:
            key = row.get(group_key)
            totals[key] = totals.get(key, 0) + row.get("event_count", 0)
    merged = sorted(
        ({group_key: k, "event_count": v} for k, v in totals.items()),
        key=lambda r: r["event_count"], reverse=True,
    )[:10]
    return {"rows": merged, "keyword": keyword, "programs": programs, "vendors": vendors}


def _concept_ranking_plain_answer(
    rows: list[dict], is_vendor: bool, keyword: str, programs: list[str],
    vendors: list[str] | None = None, period_label: str | None = None,
) -> str:
    # `programs` (the internal syslog `program` field value(s) actually
    # queried, e.g. 'wireless,info') is deliberately NOT shown here --
    # confirmed live as genuinely confusing to a user asking a plain
    # question ("why is there 'wireless,info'... it is not
    # comprehensible"). It's still logged (see the FORCE-RESOLVED log line
    # in ask()) for anyone auditing what was actually matched. `vendors`
    # is the opposite case -- the user named it explicitly, so confirming
    # the scope they asked for is expected, not confusing.
    kind = "vendor" if is_vendor else "device"
    qualifier = f"messages containing '{keyword}'"
    if vendors:
        qualifier += f" (vendor: {', '.join(vendors)})"
    if not rows:
        return f"No {kind} has any events matching {qualifier}."
    top = rows[0]
    label = top.get("vendor") if is_vendor else top.get("hostname")
    count = top.get("event_count")
    # The single top entry answers "which X has the MOST" but not "what
    # X's are affected at all" -- confirmed live as a real, distinct
    # question ("if i want to know the type of devices that has this
    # disconnections"). `rows` already holds the full merged-and-sorted
    # breakdown (see _resolve_concept_ranking), so showing all of it costs
    # nothing extra and answers both questions in one response instead of
    # requiring a second, differently-phrased round trip.
    breakdown = "; ".join(f"{(r.get('vendor') if is_vendor else r.get('hostname'))}: {r.get('event_count')}" for r in rows)
    # Same period-label pattern as _concept_count_plain_answer -- confirmed
    # live as necessary here too: a hardcoded "(cumulative, all-time)" was
    # previously always printed regardless of whether the question named a
    # time period, which was actively misleading once _resolve_concept_
    # ranking started actually honoring one.
    period = f" {period_label}" if period_label else " (cumulative, all-time)"
    return (
        f"The top {kind} for {qualifier} is {label}, with {count} matching events{period}. "
        f"Full breakdown by {kind} (busiest first): {breakdown}."
    )


async def _resolve_concept_count(
    os_client: OpenSearch, ch_client, concept_question: str, start: datetime, end: datetime,
    source_ip: str | None = None,
) -> dict | None:
    # source_ip threaded through to both discovery and the actual count --
    # confirmed live as a real gap (see _discover_concept_keyword's own
    # comment): an active device filter was previously silently dropped,
    # so a count question asked while the conversation is scoped to one
    # device answered fleet-wide instead. Unlike _resolve_concept_ranking
    # (which groups BY hostname/vendor and would be self-defeating to
    # scope to one fixed device), a count has no such conflict -- "how many
    # X for this device" is a perfectly coherent question.
    discovered = await _discover_concept_keyword(os_client, ch_client, concept_question, source_ip=source_ip)
    if not discovered:
        return None
    keyword, programs = discovered
    # Same vendor-filter reasoning as _resolve_concept_ranking. The
    # explicit-program-mention merge (same reasoning as _resolve_concept_
    # ranking) now happens inside _discover_concept_keyword itself.
    vendors = _vendors_mentioned_in(concept_question, await _real_vendor_names(ch_client))
    # Sum across every significant program, same reasoning as
    # _resolve_concept_ranking. Sequential, not asyncio.gather -- same
    # confirmed-live ch_client concurrency restriction as there (this was
    # in fact the exact call that raised the 500 in production the one
    # time this ran concurrently).
    counts = [
        await asyncio.to_thread(
            log_search_service.count_events, ch_client, keyword=keyword, program=p, vendor=v,
            source_ip=source_ip, start=start, end=end,
        )
        for p in (programs or [None])
        for v in (vendors or [None])
    ]
    return {"count": sum(counts), "keyword": keyword, "programs": programs, "vendors": vendors}


def _concept_count_plain_answer(count: int, keyword: str, programs: list[str], period_label: str | None, vendors: list[str] | None = None) -> str:
    # See _concept_ranking_plain_answer's comment -- `programs` is kept as
    # a parameter (logged by the caller) but deliberately left out of the
    # user-facing text; `vendors` is shown since the user named it
    # explicitly.
    qualifier = f"messages containing '{keyword}'"
    if vendors:
        qualifier += f" (vendor: {', '.join(vendors)})"
    period = f" {period_label}" if period_label else " (cumulative, all-time)"
    return f"There have been {count} events matching {qualifier}{period}."


# How many rows a listing concept answer shows, after merging every
# (program, vendor) pair's own results -- capped the same way
# _concept_ranking_plain_answer's breakdown is, for the same reason (an
# answer with hundreds of individual log lines spelled out is an
# unreadable wall of text, not to mention a 4000-char ConversationTurn
# risk -- see _incidents_plain_answer's own confirmed-live incident).
_LISTING_CONCEPT_MAX_ROWS = 10
# Fetched per (program, vendor) pair before merging and re-capping to
# _LISTING_CONCEPT_MAX_ROWS -- wider than the final display count so a
# pair that individually ranks low still has a fair chance of contributing
# its own most-recent rows to the final merged, re-sorted top N, the same
# "don't bet everything on a single pair" reasoning _significant_programs'
# own docstring explains for ranking/count.
_LISTING_CONCEPT_FETCH_LIMIT = 30


async def _resolve_concept_listing(
    os_client: OpenSearch, ch_client, concept_question: str, start: datetime, end: datetime,
    source_ip: str | None = None,
) -> dict | None:
    """Third sibling to _resolve_concept_ranking/_resolve_concept_count --
    same discovery step (_discover_concept_keyword: semantic_search for
    real examples, reduce to a verified recurring keyword), but returns the
    actual matching log ROWS (via log_search_service.search_logs, which
    already orders by event_time DESC -- "recent" is satisfied for free)
    instead of an aggregate count or ranking. See _unresolved_listing_
    concept's docstring for the confirmed live gap this closes.

    source_ip, same reasoning as _resolve_concept_count: threaded through
    to both discovery and the actual row fetch, so an active device filter
    is respected instead of silently dropped (confirmed live as a real,
    not theoretical gap -- a listing question asked about one specific
    device came back with OTHER devices' unrelated log lines instead)."""
    discovered = await _discover_concept_keyword(os_client, ch_client, concept_question, source_ip=source_ip)
    if not discovered:
        return None
    keyword, programs = discovered
    # Same vendor-filter reasoning as _resolve_concept_ranking/_resolve_
    # concept_count. The explicit-program-mention merge now happens inside
    # _discover_concept_keyword itself (see its own comment for the
    # confirmed-live dominant-evidence guard this pathway specifically
    # exposed, since pooling-by-recency across programs -- unlike ranking/
    # count's own sum-across-programs -- lets one unrelated, high-volume
    # program's rows silently crowd out a rare but correct one).
    vendors = _vendors_mentioned_in(concept_question, await _real_vendor_names(ch_client))
    # Sequential, not asyncio.gather -- same confirmed-live ch_client
    # concurrency restriction as every other multi-call site in this file.
    responses = [
        await asyncio.to_thread(
            log_search_service.search_logs, ch_client, keyword=keyword, program=p, vendor=v,
            source_ip=source_ip, start=start, end=end, limit=_LISTING_CONCEPT_FETCH_LIMIT,
        )
        for p in (programs or [None])
        for v in (vendors or [None])
    ]
    merged = sorted((item for r in responses for item in r.items), key=lambda i: i.event_time, reverse=True)
    return {
        "rows": merged[:_LISTING_CONCEPT_MAX_ROWS],
        "truncated": len(merged) > _LISTING_CONCEPT_MAX_ROWS,
        "keyword": keyword, "programs": programs, "vendors": vendors,
    }


def _concept_listing_plain_answer(
    rows: list, keyword: str, programs: list[str], vendors: list[str] | None, period_label: str | None, truncated: bool,
) -> str:
    # Same qualifier/period/vendor-disclosure conventions as
    # _concept_count_plain_answer -- `programs` logged by the caller, not
    # shown here (confirmed confusing to a plain question, see _concept_
    # ranking_plain_answer's own comment); `vendors` shown since the user
    # named it explicitly.
    qualifier = f"messages containing '{keyword}'"
    if vendors:
        qualifier += f" (vendor: {', '.join(vendors)})"
    period = f" {period_label}" if period_label else " (cumulative, all-time)"
    if not rows:
        return f"No events matching {qualifier}{period}."
    lines = [f"{r.event_time.isoformat()} {r.hostname}: {_truncate(r.message.strip(), 200)}" for r in rows]
    more_note = " (more exist -- showing only the most recent)" if truncated else ""
    return (
        f"{len(rows)} most recent event(s) matching {qualifier}{period}{more_note}: " + " | ".join(lines)
    )


# How many rows a plain device log listing shows -- same cap/fetch-limit
# split and same reasoning as _LISTING_CONCEPT_MAX_ROWS/_LISTING_CONCEPT_
# FETCH_LIMIT just above, reused directly rather than duplicated since this
# is the identical "don't dump hundreds of log lines into one answer"
# concern, just for a keyword-less fetch instead of a keyword-grounded one.
def _log_listing_plain_answer(rows: list, device_label: str, label: str, truncated: bool) -> str:
    """Plain-language answer for the keyword-less device log listing (see
    the new force-resolve block in ask() that calls this), formatted the
    same multi-line way as _semantic_search_hits_plain_answer -- one line
    per log row rather than a single run-on sentence, same readability
    fix and same reasoning (the frontend's `.chat-bubble-text` already
    preserves "\n")."""
    if not rows:
        return f"No log lines found for {device_label}, {label}."
    lines = [f"- {r.event_time.isoformat()} [{r.severity}] {r.program}: {_truncate(r.message.strip(), 200)}" for r in rows]
    more_note = " (more exist -- showing only the most recent)" if truncated else ""
    return f"{len(rows)} log line(s) for {device_label}, {label}{more_note}:\n\n" + "\n".join(lines)


def _log_entries_to_hits(entries: list) -> list[LogHit]:
    """Converts log_search_service's LogEntry rows (an exact ClickHouse
    filter match, no relevance ranking) into LogHit, so they can be
    attached as this response's `sources` -- the UI's "Cited log lines"
    table reads from `sources` regardless of which path produced them,
    semantic_search's own ranked hits included. `score` is a LogHit-only
    field semantic_search populates from OpenSearch's own relevance
    ranking; set to 1.0 here since these rows are exact filter matches,
    not similarity-ranked -- there's no real per-row score to report, and
    1.0 reads as "fully relevant" rather than implying a comparison to a
    ranking that was never computed."""
    return [
        LogHit(
            event_time=e.event_time, source_ip=e.source_ip, hostname=e.hostname, vendor=e.vendor,
            severity=e.severity, program=e.program, predicted_category=e.predicted_category,
            message=e.message, is_anomaly=e.is_anomaly, anomaly_reasons=e.anomaly_reasons, score=1.0,
        )
        for e in entries
    ]


# Loose enough to catch a real dotted-quad before it's used as a literal
# `hostname =` equality match (which is all this guards against -- an
# actual malformed IP still fails at the database as "no such value",
# exactly as today, just via source_ip instead of hostname).
_IPV4_SHAPE_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# Module-level (not local to _sanitize_equality_filters) so other optional-
# filter call sites can reuse it -- confirmed needed: asked "which devices
# have gone quiet" (no specific name given), the model passed
# hostname='*' to silent_devices rather than omitting the argument. A
# plain substring filter treats '*' as a literal character (no real
# hostname contains one), so this would have silently matched nothing even
# with real silent devices present -- it only happened not to matter
# because the real result was already empty before filtering. Same
# underlying pattern as 'none'/'null'/'None' elsewhere, just a glob-style
# placeholder instead of a word.
_PLACEHOLDER_STRINGS = frozenset({"none", "null", "n/a", "na", "unknown", "any", "unset", "*", "all", ""})


def _is_real_filter_value(value) -> bool:
    """True if `value` looks like an actual filter someone meant, not a
    placeholder the model sent instead of simply omitting an optional
    argument (see _PLACEHOLDER_STRINGS)."""
    return isinstance(value, str) and value.strip().lower() not in _PLACEHOLDER_STRINGS


async def _sanitize_equality_filters(args: dict, question: str | None = None, ch_client=None) -> dict:
    """Guards confirmed net-flow failure modes in the model's own tool-call
    arguments, none caught by _parse_tool_bool/_parse_tool_int since all
    are valid-shaped strings, not an obviously-wrong type:
    (1) a severity value the model invented instead of omitting the
    argument -- confirmed: the literal string 'none' (not one of the 8 real
    severities above) for 'how many events ... yesterday', which
    _build_conditions' `if value:` check still treats as a real filter,
    silently forcing count=0 regardless of the real answer; (2)
    duplicating the hostname's own value into an unrelated equality field
    -- confirmed: 'how many events today for PTP_Ksara_to_Chams_Anjar'
    called count_events with program='PTP_Ksara_to_Chams_Anjar' as well as
    hostname=(the same value), but `program` holds a process/service name
    (e.g. 'sshd'), never a hostname, so that condition can also never
    match any row -- again silently forcing count=0 on what should have
    been a real, non-zero count; (3) a generic placeholder word in place of
    simply omitting an optional argument -- confirmed: a redirected
    semantic_search call during a UI-filter test carried vendor='None' (the
    literal string, not Python None) straight through from the model's own
    JSON. `vendor` has no fixed enum to validate against the way severity
    does, but it's open-ended free text describing a real vendor name
    ('mikrotik', 'cisco', ...), and no real vendor is ever literally the
    word 'none'/'null'/etc, so these are always a placeholder rather than a
    genuine filter whatever field they show up in; (4) an IP address put in
    `hostname` instead of `source_ip` -- confirmed: with the UI's Source IP
    filter set to 172.20.17.68, the model's own tool call put that value
    under `hostname` (no `source_ip` key at all). The `hostname` column
    holds names like 'PTP_Ksara_to_Chams_Anjar', never a raw IP string, so
    that equality condition matched zero rows -- a busy device's real,
    non-zero count silently came back 0. Moved to `source_ip` instead
    whenever `hostname` is IP-shaped and `source_ip` isn't already set to
    something else (never overwrites a source_ip the model separately,
    correctly provided). (5) the model names the argument `device` instead
    of the tool schema's actual parameter name `hostname` -- confirmed:
    asked "what about the devices that showed wireless disconnections
    today" (a question whose own text says "devices"), the model's
    count_events call carried `device='ND_SAIDA1-LGB[SAIDA] | IBL[SAIDA]'`.
    `device` isn't a real parameter (see the count_events tool schema --
    only `hostname` exists), so it was silently ignored entirely: the call
    executed completely UNSCOPED, returning a whole-network count instead
    of the one real per-device count that was actually available, and nothing
    downstream had any way to tell the model's filter intent had been lost.
    Promoted into `hostname` whenever `hostname` isn't already set to a
    real value of its own (never overwrites a correctly-named hostname the
    model also provided). (6) a severity filter the question never asked
    for at all -- confirmed: asked "for mikrotik only" (no severity word
    anywhere in the question, and nothing in this codebase ever legitimately
    carries a severity filter across turns the way hostname/anomaly-reason
    do), the model's count_events call carried severity='crit' out of
    nowhere, silently narrowing an otherwise-answerable question down to
    critical-only events and all but guaranteeing a false/incomplete zero
    on top of this same incident's other problems. Unlike (1) above (an
    invalid severity VALUE), this is a valid value with no basis in the
    actual question -- grounded against `question` (only when given; a
    caller that can't supply one keeps the pre-existing, ungrounded
    behavior rather than being forced to guess) via a small word/synonym
    list, since there's no way to infer "the user meant this severity"
    from nothing. (7) a real VENDOR name put in `hostname`/`device`
    instead of `vendor` -- confirmed: "for mikrotik only" (mikrotik is a
    vendor, established throughout the whole conversation, never a real
    device name in this dataset) had the model's count_events call carry
    `device='MikroTik'`. (6)'s fix had already promoted that into
    `hostname`, which then made _resolve_hostname_fuzzy's substring
    search actually find and "resolve" it to some real but almost
    certainly unrelated device whose hostname happens to literally
    contain 'MikroTik' -- a confidently wrong scope, not an honest zero.
    Checked against the real, current vendor list (ch_client, via
    _real_vendor_names -- the same "no hardcoded enum" approach already
    used for program values and for concept-keyword discovery) whenever
    the resulting `hostname` exactly matches one (case-insensitive);
    moved to `vendor` instead, clearing `hostname`, unless `vendor` is
    already set to something else. Only runs when ch_client is given (a
    caller that can't supply one keeps the pre-existing behavior rather
    than being forced to guess). Returns a copy with any such field
    moved, promoted, or cleared to None; everything else passes through
    unchanged."""
    out = dict(args)
    device_alias = out.pop("device", None)
    if _is_real_filter_value(device_alias) and not _is_real_filter_value(out.get("hostname")):
        out["hostname"] = device_alias
    hostname = out.get("hostname")
    if ch_client is not None and isinstance(hostname, str) and hostname.strip() and not _is_real_filter_value(out.get("vendor")):
        known_vendors = {v.lower() for v in await _real_vendor_names(ch_client)}
        if hostname.strip().lower() in known_vendors:
            out["vendor"] = hostname.strip()
            out["hostname"] = None
    hostname = out.get("hostname")
    if isinstance(hostname, str) and _IPV4_SHAPE_RE.match(hostname.strip()):
        # Always cleared -- an IP-shaped value is never a valid `hostname`
        # filter regardless of what source_ip already holds. Only BACKFILLS
        # source_ip when it's not already set to something else, so a
        # separately-correct source_ip the model also provided is never
        # overwritten by this recovery path.
        if not out.get("source_ip"):
            out["source_ip"] = hostname.strip()
        out["hostname"] = None
    severity = out.get("severity")
    if isinstance(severity, str) and severity.strip().lower() not in _VALID_SEVERITIES:
        out["severity"] = None
    severity = out.get("severity")
    if isinstance(severity, str) and severity.strip() and question is not None:
        synonyms = _SEVERITY_QUESTION_SYNONYMS.get(severity.strip().lower(), ())
        if not any(s in question.lower() for s in synonyms):
            out["severity"] = None
    for field in ("hostname", "source_ip", "vendor", "program", "keyword"):
        value = out.get(field)
        if isinstance(value, str) and value.strip().lower() in _PLACEHOLDER_STRINGS:
            out[field] = None
    hostname = out.get("hostname")
    if isinstance(hostname, str) and hostname.strip():
        for field in ("program", "vendor", "source_ip", "keyword"):
            value = out.get(field)
            if isinstance(value, str) and value.strip().lower() == hostname.strip().lower():
                out[field] = None
    return out


async def _resolve_hostname_fuzzy(ch_client: Client, hostname: str) -> tuple[str | None, str | None]:
    """If `hostname` doesn't exactly match any real device, try a case-
    insensitive SUBSTRING match via device_service.list_devices -- which
    already supports exactly this (see its own docstring: hostname is
    matched with positionCaseInsensitive, not equality) -- before accepting
    a count_events/search_logs zero as genuine. Searches a generous year of
    history independent of whatever window the actual count/search is
    scoped to, since resolving a NAME is a different question from "did
    this device have activity in this window".

    Confirmed as a real gap, not hypothetical: "give the top 10 logs for
    anjar MKT" (a casual, partial reference -- the real hostname is
    'PTP_Ksara_to_Chams_Anjar') returned a correct-but-unhelpful zero via
    exact match, when a substring search finds the real device immediately
    and unambiguously. Deliberately NOT changing count_events/search_logs
    themselves to fuzzy-match -- those also back the plain Log Search page,
    where an operator typing a deliberately narrow, exact hostname should
    get an exact answer, not a surprise substring expansion.

    Tries the WHOLE string as a substring first, then falls back to each
    individual word in it (split on whitespace/underscore/hyphen, 3+ chars)
    -- confirmed necessary, not just defensive: "anjar MKT" doesn't
    substring-match 'PTP_Ksara_to_Chams_Anjar' as a WHOLE phrase at all
    (there's no "MKT" anywhere in the real name -- "MKT" was the user's own
    shorthand for the vendor, mikrotik, concatenated onto the device
    nickname, not part of it), so a single whole-string search found
    nothing and never resolved. Searching "anjar" and "MKT" separately
    lets the real device-name fragment match on its own even when mixed
    with unrelated words in the same casual phrase.

    Returns (resolved_hostname, note): resolved_hostname is the real
    hostname when EXACTLY one real device matched (None otherwise -- zero
    matches means genuinely no such device even loosely; more than one
    DISTINCT device is ambiguous and must not be guessed at). note is
    non-None whenever this is worth relaying to the model (a resolution
    happened, or the match was ambiguous), so the final answer can say so
    instead of silently substituting or silently staying at an unexplained
    zero.

    The whole-string search is resolved FIRST, on its own, before ever
    trying the word-split fallback -- confirmed as a real, reproduced bug
    on net-flow: a bare follow-up truncated the real hostname
    'MKT_SOC-MUTUELLE_link2[SNFL]_TO_SNFL' to 'MKT_SOC-MUTUELLE_link2' (the
    identifier regex stops at '['), and the whole-string search alone
    correctly, UNAMBIGUOUSLY matched that one real device -- but the
    original code went on to ALSO search every split word unconditionally
    and merged everything into one pool, and the generic word 'MKT' (a
    vendor-name fragment shared with the unrelated real device
    'MKT-NETPRO[ZAHLE]-MGMT') joined the pool too, turning an already-
    resolved single match into a false "ambiguous, matches 2 devices"
    verdict -- which silently left the caller's count at the real zero
    from the ORIGINAL (unresolved, truncated) query, with no visible
    explanation. Splitting into words is now tried only when the whole
    string itself matched nothing at all, preserving the original
    motivating case ('anjar MKT' doesn't substring-match the real device
    name as a whole phrase, so word-splitting is still what finds it).
    """
    async def _search(term: str) -> dict[str, object]:
        candidates = await asyncio.to_thread(
            device_service.list_devices,
            ch_client,
            hostname=term,
            start=datetime.now(timezone.utc) - timedelta(days=365),
            limit=5,
        )
        return {d.hostname: d for d in candidates.items}

    def _verdict(matches: dict[str, object]) -> tuple[str | None, str | None] | None:
        if len(matches) == 1:
            resolved = next(iter(matches))
            return resolved, f"'{hostname}' isn't an exact device name -- resolved to the real device '{resolved}'."
        if len(matches) > 1:
            names = ", ".join(matches)
            return None, (
                f"'{hostname}' isn't an exact device name and matches more than one real device "
                f"({names}) -- tell the user which devices matched and ask them to pick one, don't guess."
            )
        return None

    whole_string_verdict = _verdict(await _search(hostname))
    if whole_string_verdict is not None:
        return whole_string_verdict

    matches: dict[str, object] = {}
    for word in (w for w in re.split(r"[\s_-]+", hostname) if len(w) >= 3):
        matches.update(await _search(word))
        if len(matches) > 4:
            # Already clearly too broad to narrow down further (e.g. a
            # short, common word) -- stop early rather than keep searching.
            break
    return _verdict(matches) or (None, None)


async def _resolve_program_fuzzy(ch_client: Client, program: str) -> tuple[str | None, str | None]:
    """If `program` doesn't exactly match any real value, try a case-
    insensitive SUBSTRING match against the distinct program values
    actually in use (log_search_service.get_filter_options' own
    groupUniqArray(program), already built for the Log Search page's
    dropdown) before accepting a count_events/search_logs/aggregate_events
    zero as genuine.

    Confirmed as a real gap, not hypothetical: asked 'top device with
    wireless disconnections', the real data plainly contains wireless
    activity (program='wireless,debug', message 'wlan1: failed to select
    network') -- but `program` is an EXACT-equality filter (see
    _build_conditions), and RouterOS (and similar vendors) write a
    comma-separated list of facility/category tags into this field rather
    than a single clean process name like 'sshd', so neither a human nor
    the model would ever guess the literal string 'wireless,debug' to
    query by. A plain 'wireless' query against an exact-match filter
    silently returns zero, indistinguishable from "no wireless activity at
    all" -- exactly the failure mode _resolve_hostname_fuzzy already
    solves for hostnames, applied here to the identical problem for
    program.

    Deliberately NOT changing log_search_service._build_conditions itself
    to substring-match program -- that also backs the human-facing Log
    Search page, where an operator picking an exact value from the filter
    dropdown should get an exact answer, not a surprise expansion (same
    reasoning _resolve_hostname_fuzzy's own docstring gives for not
    changing search_logs/count_events directly for hostname).

    Returns (resolved_program, note) -- resolved_program is the one real
    value matched (None if zero or multiple matched -- never guess between
    several plausible values, same policy as every other resolver here)."""
    options = await asyncio.to_thread(log_search_service.get_filter_options, ch_client)
    lowered = program.strip().lower()
    matches = [p for p in options.programs if lowered in p.lower()]
    if len(matches) == 1:
        return matches[0], f"'{program}' isn't an exact program value -- matched to the real value '{matches[0]}'."
    if len(matches) > 1:
        values = ", ".join(matches)
        return None, (
            f"'{program}' isn't an exact program value and matches more than one real value "
            f"({values}) -- tell the user which matched and ask them to pick one, don't guess."
        )
    return None, None


async def _count_events_resolving_hostname(
    ch_client: Client, *, hostname: str | None, program: str | None = None, **kwargs,
) -> tuple[int, str | None, str | None]:
    """log_search_service.count_events with the _resolve_hostname_fuzzy AND
    _resolve_program_fuzzy fallbacks applied -- see their docstrings.
    Returns (count, effective_hostname, note) -- effective_hostname is
    whichever hostname actually produced `count` (unchanged, or the
    fuzzy-resolved name), so a caller resolving the SAME hostname across
    multiple periods (a comparison) can reuse it on subsequent calls
    instead of re-resolving (and re-querying device_service) every time.
    program is resolved too when needed, but only internally (folded into
    `note`, not returned separately) -- unlike hostname, nothing in ask()
    currently needs to reuse a resolved program across repeated calls."""
    count = await asyncio.to_thread(log_search_service.count_events, ch_client, hostname=hostname, program=program, **kwargs)
    if count:
        return count, hostname, None
    notes = []
    effective_hostname = hostname
    if hostname:
        resolved, note = await _resolve_hostname_fuzzy(ch_client, hostname)
        if note:
            notes.append(note)
        if resolved:
            effective_hostname = resolved
            count = await asyncio.to_thread(log_search_service.count_events, ch_client, hostname=effective_hostname, program=program, **kwargs)
    if not count and program:
        resolved, note = await _resolve_program_fuzzy(ch_client, program)
        if note:
            notes.append(note)
        if resolved:
            count = await asyncio.to_thread(log_search_service.count_events, ch_client, hostname=effective_hostname, program=resolved, **kwargs)
    return count, effective_hostname, (" ".join(notes) or None)


async def _search_logs_resolving_hostname(ch_client: Client, *, hostname: str | None, program: str | None = None, **kwargs):
    """log_search_service.search_logs with the _resolve_hostname_fuzzy AND
    _resolve_program_fuzzy fallbacks applied -- see their docstrings.
    Returns (LogSearchResponse, note)."""
    result = await asyncio.to_thread(log_search_service.search_logs, ch_client, hostname=hostname, program=program, **kwargs)
    if result.items:
        return result, None
    notes = []
    effective_hostname = hostname
    if hostname:
        resolved, note = await _resolve_hostname_fuzzy(ch_client, hostname)
        if note:
            notes.append(note)
        if resolved:
            effective_hostname = resolved
            result = await asyncio.to_thread(log_search_service.search_logs, ch_client, hostname=effective_hostname, program=program, **kwargs)
    if not result.items and program:
        resolved, note = await _resolve_program_fuzzy(ch_client, program)
        if note:
            notes.append(note)
        if resolved:
            result = await asyncio.to_thread(log_search_service.search_logs, ch_client, hostname=effective_hostname, program=resolved, **kwargs)
    return result, (" ".join(notes) or None)


async def _aggregate_events_resolving_hostname(
    ch_client: Client, *, hostname: str | None, program: str | None = None, **kwargs,
) -> tuple[list[dict], str | None]:
    """log_search_service.aggregate_events with the _resolve_hostname_fuzzy
    AND _resolve_program_fuzzy fallbacks applied -- see their docstrings.
    Returns (rows, note)."""
    rows = await asyncio.to_thread(log_search_service.aggregate_events, ch_client, hostname=hostname, program=program, **kwargs)
    if rows:
        return rows, None
    notes = []
    effective_hostname = hostname
    if hostname:
        resolved, note = await _resolve_hostname_fuzzy(ch_client, hostname)
        if note:
            notes.append(note)
        if resolved:
            effective_hostname = resolved
            rows = await asyncio.to_thread(log_search_service.aggregate_events, ch_client, hostname=effective_hostname, program=program, **kwargs)
    if not rows and program:
        resolved, note = await _resolve_program_fuzzy(ch_client, program)
        if note:
            notes.append(note)
        if resolved:
            rows = await asyncio.to_thread(log_search_service.aggregate_events, ch_client, hostname=effective_hostname, program=resolved, **kwargs)
    return rows, (" ".join(notes) or None)


async def _execute_tool(
    name: str, arguments: dict, os_client: OpenSearch, ch_client: Client, db: AsyncSession, question: str | None = None,
) -> tuple[dict, list[LogHit]]:
    """Returns (JSON-able result for the model, LogHits to surface as this
    response's cited sources -- only semantic_search produces any). question
    is the user's current-turn question text, passed through to
    _sanitize_equality_filters so it can ground a model-supplied severity
    filter against it -- optional (defaults to None, pre-existing
    ungrounded behavior) since not every caller has it on hand."""
    arguments = await _sanitize_equality_filters(arguments, question, ch_client)
    if name == "list_devices":
        hostname_filter = arguments.get("hostname")
        if not _is_real_filter_value(hostname_filter):
            hostname_filter = None
        start = _parse_tool_datetime(arguments.get("start"))
        if hostname_filter and not start:
            # A name lookup/disambiguation, not a "busiest in a recent
            # window" ranking -- widen the search so a device with no
            # traffic in list_devices' own default 24h window still turns
            # up by name, same reasoning as _resolve_hostname_fuzzy's own
            # 365-day lookback.
            start = datetime.now(timezone.utc) - timedelta(days=365)
        result = await asyncio.to_thread(
            device_service.list_devices,
            ch_client,
            hostname=hostname_filter,
            start=start,
            end=_parse_tool_datetime(arguments.get("end")),
            limit=min(_parse_tool_int(arguments.get("limit"), 10), 50),
        )
        list_result = {
            "devices_sorted_busiest_first": [
                {"ip": d.ip, "hostname": d.hostname, "vendor": d.vendor, "event_count": d.event_count,
                 "resolution_method": d.resolution_method, "last_seen": d.last_seen.isoformat()}
                for d in result.items
            ],
        }
        if hostname_filter:
            # Confirmed as a real bug, not hypothetical: asked "which devices
            # have anjar in the name" right after an earlier turn's ambiguity
            # note had listed BOTH anjar-matching AND unrelated MKT-matching
            # devices (from a previous two-word "anjar MKT" search), the
            # model's final answer merged this turn's clean, correct 3-device
            # result with those unrelated MKT devices from the EARLIER note --
            # fabricating 5 devices that were never part of THIS call's
            # result. Nothing told it this result was complete and
            # exhaustive on its own; it's easy for a small model to treat an
            # explicit list shown earlier in the same conversation as still
            # relevant. Spelled out explicitly to close that gap.
            list_result["note"] = (
                f"These are the ONLY devices matching hostname containing '{hostname_filter}' -- "
                "do not add any other device mentioned earlier in this conversation, even if it also "
                "seemed related."
            )
        return list_result, []

    if name == "anomaly_summary":
        limit = min(_parse_tool_int(arguments.get("limit"), 10), 50)
        reason_filter = arguments.get("reason")
        resolved_reason, reason_note = (
            _resolve_anomaly_reason(reason_filter) if _is_real_filter_value(reason_filter) else (None, None)
        )
        if reason_filter and not resolved_reason:
            # Couldn't confidently map the given phrase to one real category
            # (no match, or ambiguous between several) -- say so rather than
            # silently falling back to an unfiltered/wrong-reason result.
            return {"error": reason_note}, []
        if resolved_reason:
            is_vendor = arguments.get("group_by") == "vendor"
            breakdown = await asyncio.to_thread(
                anomaly_summary_service.list_vendor_summary if is_vendor else anomaly_summary_service.list_device_summary,
                ch_client,
            )
            filtered = [r for r in breakdown if (r.anomaly_reason if is_vendor else r["anomaly_reason"]) == resolved_reason]
            key = "vendors_ranked_by_reason_count" if is_vendor else "devices_ranked_by_reason_count"
            rows = (
                [{"vendor": r.vendor, "device_count": r.device_count, "event_count": r.event_count,
                  "first_seen": r.first_seen.isoformat(), "last_seen": r.last_seen.isoformat()}
                 for r in filtered[:limit]]
                if is_vendor else
                [{"hostname": r["hostname"], "source_ip": r["source_ip"], "vendor": r["vendor"],
                  "event_count": r["event_count"], "first_seen": r["first_seen"].isoformat(),
                  "last_seen": r["last_seen"].isoformat()}
                 for r in filtered[:limit]]
            )
            return {
                key: rows,
                "reason": resolved_reason,
                "note": (
                    f"Already filtered to anomaly_reason='{resolved_reason}' and sorted by event_count "
                    "descending -- the first entry IS the answer to 'which has the most', no further "
                    "filtering or math needed. Cumulative, ALL-TIME total (not scoped to any time "
                    "window)." + (f" {reason_note}" if reason_note else "")
                ),
            }, []
        note = (
            "Cumulative, ALL-TIME totals (not scoped to any time window) -- do not describe this as "
            "'today' or 'this week'. Does not include acknowledgment status. For 'which has the MOST "
            "anomalies', use ONLY the *_ranked_by_total_anomalies list -- it's already sorted, so the "
            "first entry is the answer. The *_breakdown_by_reason list is PER REASON (one entity can "
            "appear in it several times, once per reason) -- NEVER sum or compare its event_count "
            "values to answer a 'which has the most' question, that double-counts an entity with "
            "multiple reasons; it's only for 'what reasons does X have' style questions."
        )
        if arguments.get("group_by") == "vendor":
            # Sequential, not asyncio.gather -- confirmed live:
            # clickhouse_connect's Client raises ProgrammingError ("Attempt
            # to execute concurrent queries within the same session") when
            # two queries run concurrently on the SAME client instance, even
            # each wrapped in its own to_thread. Unlike
            # list_device_summary_with_acks' concurrent gather elsewhere in
            # this file, which is safe because it pairs a ClickHouse query
            # with a SEPARATE Postgres connection, both queries here share
            # this one ch_client.
            totals = await asyncio.to_thread(anomaly_summary_service.list_vendor_total_anomalies, ch_client)
            breakdown = await asyncio.to_thread(anomaly_summary_service.list_vendor_summary, ch_client)
            return {
                "vendors_ranked_by_total_anomalies": [
                    {"vendor": r["vendor"], "device_count": r["device_count"],
                     "anomaly_event_count": r["anomaly_event_count"],
                     "first_seen": r["first_seen"].isoformat(), "last_seen": r["last_seen"].isoformat()}
                    for r in totals[:limit]
                ],
                "vendor_breakdown_by_reason": [
                    {"vendor": r.vendor, "anomaly_reason": r.anomaly_reason, "device_count": r.device_count,
                     "event_count": r.event_count, "first_seen": r.first_seen.isoformat(),
                     "last_seen": r.last_seen.isoformat()}
                    for r in breakdown[:limit]
                ],
                "note": note,
            }, []
        # Sequential for the same reason as the vendor branch above.
        totals = await asyncio.to_thread(anomaly_summary_service.list_device_total_anomalies, ch_client)
        breakdown = await asyncio.to_thread(anomaly_summary_service.list_device_summary, ch_client)
        return {
            "devices_ranked_by_total_anomalies": [
                {"hostname": r["hostname"], "source_ip": r["source_ip"], "vendor": r["vendor"],
                 "anomaly_event_count": r["anomaly_event_count"],
                 "first_seen": r["first_seen"].isoformat(), "last_seen": r["last_seen"].isoformat()}
                for r in totals[:limit]
            ],
            "device_breakdown_by_reason": [
                {"hostname": r["hostname"], "source_ip": r["source_ip"], "vendor": r["vendor"],
                 "anomaly_reason": r["anomaly_reason"], "event_count": r["event_count"],
                 "first_seen": r["first_seen"].isoformat(), "last_seen": r["last_seen"].isoformat()}
                for r in breakdown[:limit]
            ],
            "note": note,
        }, []

    if name == "correlated_incidents":
        end = _parse_tool_datetime(arguments.get("end")) or datetime.now(timezone.utc)
        start = _parse_tool_datetime(arguments.get("start")) or (end - timedelta(hours=24))
        vendor_filter = arguments.get("vendor")
        if not _is_real_filter_value(vendor_filter):
            vendor_filter = None
        incidents = await asyncio.to_thread(
            incident_correlation_service.correlate_incidents, ch_client, start=start, end=end, vendor=vendor_filter,
        )
        return {
            "incidents": [
                {
                    "incident_start": i["incident_start"].isoformat(), "incident_end": i["incident_end"].isoformat(),
                    "event_count": i["event_count"], "devices_affected": i["devices_affected"],
                    "anomaly_reasons_seen": i["anomaly_reasons_seen"],
                    "root_cause": {**i["root_cause"], "event_time": i["root_cause"]["event_time"].isoformat()},
                    "related_events": [{**e, "event_time": e["event_time"].isoformat()} for e in i["related_events"]],
                }
                for i in incidents
            ],
            "note": (
                "Root cause is only the EARLIEST event in each group (time proximity, no network "
                "topology data) -- a reasonable guess, not a verified causal link. Say so, don't state "
                "it as confirmed."
                if incidents else
                "No cross-device incident found in this window -- either nothing anomalous happened, or "
                "the anomalies that did happen were isolated to single devices (not grouped here; see "
                "anomaly_summary for those)."
            ),
        }, []

    if name == "alert_rules":
        name_filter = arguments.get("name")
        rules = await alert_service.list_rules(db)
        if _is_real_filter_value(name_filter):
            rules = [r for r in rules if name_filter.lower() in r.name.lower()]
        return {
            "alert_rules": [
                {
                    "name": r.name, "enabled": r.enabled, "hostname": r.hostname, "source_ip": r.source_ip,
                    "program": r.program, "severity": r.severity, "predicted_category": r.predicted_category,
                    "only_anomalies": r.only_anomalies, "window_minutes": r.window_minutes,
                    "threshold": r.threshold, "cooldown_minutes": r.cooldown_minutes,
                    "last_triggered_at": r.last_triggered_at.isoformat() if r.last_triggered_at else None,
                }
                for r in rules
            ],
        }, []

    if name == "silent_devices":
        hostname_filter = arguments.get("hostname")
        devices = await device_silence_service.list_silent_devices(db)
        if _is_real_filter_value(hostname_filter):
            devices = [d for d in devices if d.hostname and hostname_filter.lower() in d.hostname.lower()]
        return {
            "currently_silent_devices": [
                {
                    "hostname": d.hostname, "source_ip": d.source_ip,
                    "expected_interval_minutes": d.expected_interval_minutes,
                    "last_seen_at": d.last_seen_at.isoformat(),
                    "silence_started_at": d.silence_started_at.isoformat() if d.silence_started_at else None,
                }
                for d in devices
            ],
            "note": "Every row here is currently, presently silent -- absence from this list means the device IS reporting normally.",
        }, []

    if name == "audit_log":
        contains_filter = arguments.get("contains")
        entries = await audit_service.list_audit_log(
            db,
            since=_parse_tool_datetime(arguments.get("start")),
            limit=min(_parse_tool_int(arguments.get("limit"), 20), 100),
        )
        if _is_real_filter_value(contains_filter):
            needle = contains_filter.lower()
            entries = [e for e in entries if needle in e.action.lower() or needle in e.target.lower()]
        return {
            "audit_log_most_recent_first": [
                {
                    "actor": e.actor_username or "system", "action": e.action, "target": e.target,
                    "details": e.details, "created_at": e.created_at.isoformat(),
                }
                for e in entries
            ],
        }, []

    if name == "relay_source_ips":
        ip_filter = arguments.get("ip")
        rows = await relay_service.list_relay_source_ips(db)
        if _is_real_filter_value(ip_filter):
            rows = [r for r in rows if ip_filter.lower() in r.ip.lower()]
        return {
            "relay_source_ips": [{"ip": r.ip, "note": r.note} for r in rows],
        }, []

    if name == "count_events":
        # _count_events_resolving_hostname always returns a 3-tuple
        # (count, effective_hostname, note) -- confirmed live as a severe,
        # pre-existing bug: unpacking into only 2 names here raised
        # "ValueError: too many values to unpack" on EVERY count_events
        # tool call, unconditionally, regardless of arguments. The
        # resolved hostname itself isn't needed again after this one-off
        # call (unlike the period-comparison call sites elsewhere in this
        # file, which reuse it across repeated calls for the same
        # hostname), so it's discarded here, same as before this fix in
        # effect -- only the unpacking arity was wrong.
        count, _resolved_hostname, hostname_note = await _count_events_resolving_hostname(
            ch_client,
            hostname=arguments.get("hostname"),
            source_ip=arguments.get("source_ip"),
            vendor=arguments.get("vendor"),
            severity=arguments.get("severity"),
            program=arguments.get("program"),
            keyword=arguments.get("keyword"),
            only_anomalies=_parse_tool_bool(arguments.get("only_anomalies")),
            start=_parse_tool_datetime(arguments.get("start")),
            end=_parse_tool_datetime(arguments.get("end")),
        )
        result = {"count": count}
        if hostname_note:
            result["note"] = hostname_note
        return result, []

    if name == "search_logs":
        result, hostname_note = await _search_logs_resolving_hostname(
            ch_client,
            hostname=arguments.get("hostname"),
            source_ip=arguments.get("source_ip"),
            vendor=arguments.get("vendor"),
            severity=arguments.get("severity"),
            program=arguments.get("program"),
            keyword=arguments.get("keyword"),
            only_anomalies=_parse_tool_bool(arguments.get("only_anomalies")),
            start=_parse_tool_datetime(arguments.get("start")),
            end=_parse_tool_datetime(arguments.get("end")),
            limit=min(_parse_tool_int(arguments.get("limit"), 20), 50),
        )
        # Surfaced in the UI's "Cited log lines" table, same as
        # semantic_search's hits -- previously search_logs's rows were only
        # ever shown to the MODEL (as JSON text) and never to the user, so
        # "Cited log lines: No related log lines were found" displayed even
        # when the model's answer was built from real rows it had actually
        # seen, with nothing to actually verify it against. score=1.0 is a
        # sentinel (an exact filter match, not a fuzzy semantic-similarity
        # value), not a value comparable to semantic_search's real scores.
        hits = [
            LogHit(
                event_time=i.event_time, source_ip=i.source_ip, hostname=i.hostname, vendor=i.vendor,
                severity=i.severity, program=i.program, predicted_category=i.predicted_category,
                message=i.message, is_anomaly=i.is_anomaly, anomaly_reasons=i.anomaly_reasons, score=1.0,
            )
            for i in result.items
        ]
        search_result = {
            "has_more_beyond_this_page": result.has_more,
            "matching_rows": [
                {"event_time": i.event_time.isoformat(), "hostname": i.hostname, "source_ip": i.source_ip,
                 "severity": i.severity, "program": i.program,
                 "message": _truncate(i.message, _MAX_MESSAGE_CHARS_IN_PROMPT),
                 "is_anomaly": i.is_anomaly, "anomaly_reasons": i.anomaly_reasons}
                for i in result.items
            ],
        }
        if hostname_note:
            search_result["note"] = hostname_note
        return search_result, hits

    if name == "aggregate_events":
        group_by = arguments.get("group_by")
        if isinstance(group_by, str):
            # Confirmed-pattern-consistent defensive handling (same class of
            # issue _parse_tool_bool/_parse_tool_int guard elsewhere): a
            # model sending a bare string instead of a one-item list for a
            # schema-typed array argument.
            group_by = [group_by]
        group_by = [g for g in (group_by or []) if isinstance(g, str)]
        if not group_by:
            return {"error": "group_by is required -- specify 1-3 columns to break the count down by."}, []
        invalid = [g for g in group_by if g not in log_search_service.GROUP_BY_COLUMNS]
        if invalid:
            return {
                "error": (
                    f"Invalid group_by column(s): {', '.join(invalid)}. Valid columns: "
                    f"{', '.join(log_search_service.GROUP_BY_COLUMNS)}."
                ),
            }, []
        reason_filter = arguments.get("reason") or arguments.get("anomaly_reason")
        resolved_reason = None
        if _is_real_filter_value(reason_filter):
            resolved_reason, reason_note = _resolve_anomaly_reason(reason_filter)
            if not resolved_reason:
                return {"error": reason_note}, []
        rows, hostname_note = await _aggregate_events_resolving_hostname(
            ch_client,
            group_by=group_by,
            hostname=arguments.get("hostname"),
            source_ip=arguments.get("source_ip"),
            vendor=arguments.get("vendor"),
            severity=arguments.get("severity"),
            program=arguments.get("program"),
            predicted_category=arguments.get("predicted_category"),
            anomaly_reason=resolved_reason,
            keyword=arguments.get("keyword"),
            only_anomalies=_parse_tool_bool(arguments.get("only_anomalies")),
            start=_parse_tool_datetime(arguments.get("start")),
            end=_parse_tool_datetime(arguments.get("end")),
            limit=min(_parse_tool_int(arguments.get("limit"), 20), log_search_service.AGGREGATE_MAX_LIMIT),
        )
        agg_result = {
            "breakdown_sorted_busiest_first": rows,
            "grouped_by": group_by,
            "note": "Already sorted by event_count descending -- the first entry IS the answer to 'which <group> has the most'.",
        }
        if hostname_note:
            agg_result["note"] += f" {hostname_note}"
        return agg_result, []

    if name == "semantic_search":
        # Confirmed live: "what about ethernet flapp[ing]" had the model
        # call semantic_search with {'query': 'ethernet flapping', ...} --
        # ignoring its own declared schema's required 'phrase' parameter
        # name (see TOOL_DEFINITIONS above) in favor of the more generic
        # "query" wording. arguments.get("phrase") then returned None,
        # silently falling through to the "related logs" default below and
        # searching for THAT instead of the user's real topic -- which
        # explains the near-zero relevance scores (0.014-0.016) and
        # generic, mostly-irrelevant "link up" hits actually returned.
        # Confirmed AGAIN live with a second re-ask of the same underlying
        # question (a later, differently-worded "explain this anomaly
        # window" request) using {'keyword': '...', ...} instead -- a
        # THIRD synonym for the same declared parameter, not a one-off.
        # Confirmed a FOURTH time afterward, in a shape that makes clear
        # synonym-chasing alone can't keep up: the real search text came
        # back under a never-before-seen 'system' key, alongside literal
        # fragments of the phrase parameter's OWN JSON schema ('type':
        # 'string', 'description': 'What to search for, in plain
        # language') echoed back as if they were argument values. With
        # none of phrase/query/keyword present, this fell through to the
        # generic "related logs" placeholder -- and since OpenSearch's
        # hybrid query (both its keyword-match half and its vector half)
        # searches for whatever text it's given, "related logs" against
        # real log content about wireless scanning naturally came back
        # empty, with nothing to distinguish that from the data genuinely
        # not being indexed yet (confirmed live: semantic_search returned
        # zero hits for a window directly confirmed, via a raw OpenSearch
        # query, to have 208 real matching documents already indexed).
        # Rather than add a fifth, sixth, ... named synonym every time the
        # model invents a new one, fall back to the CURRENT TURN'S OWN
        # question text once none of the known synonyms produced anything
        # -- every semantic_search call exists to help answer that
        # question in the first place, so it's always a meaningful search
        # phrase, never a guess, regardless of what key name (or none at
        # all) the model used to (fail to) restate it.
        phrase = arguments.get("phrase") or arguments.get("query") or arguments.get("keyword") or ""
        if not phrase and question:
            phrase = question
        sub_query = LogAssistantQuery(
            question=phrase[:1000] or "related logs",
            source_ip=arguments.get("source_ip"),
            vendor=arguments.get("vendor"),
            start=_parse_tool_datetime(arguments.get("start")),
            end=_parse_tool_datetime(arguments.get("end")),
            limit=min(_parse_tool_int(arguments.get("limit"), 10), 50),
        )
        hits = await semantic_search(os_client, sub_query)
        if not hits:
            note = await build_coverage_note(ch_client, sub_query, hits)
            return {"hits": [], "note": note or "No related log lines were found."}, []
        return {
            "hits": [
                {"event_time": h.event_time.isoformat(), "hostname": h.hostname, "source_ip": h.source_ip,
                 "severity": h.severity, "program": h.program,
                 "message": _truncate(h.message, _MAX_MESSAGE_CHARS_IN_PROMPT),
                 "is_anomaly": h.is_anomaly, "anomaly_reasons": h.anomaly_reasons}
                for h in hits
            ],
        }, hits

    return {"error": f"unknown tool '{name}'"}, []


def _semantic_search_hits_plain_answer(hits: list[LogHit]) -> str:
    """Deterministic fallback summary built directly from semantic_search's
    own retrieved hits -- same "don't trust the model to restate real data"
    rationale as _anomaly_summary_plain_answer and friends, applied to the
    one case those don't cover: an open-ended "explain this" question has
    no single fixed-shape answer to force-resolve ahead of time, but once
    the model's own follow-up summarization comes back blank (confirmed
    live, repeatedly, as unreliable on this CPU-only hardware -- see the
    blank-answer guard's own comment) despite the underlying hits being
    real and relevant, there's no reason to only ever point at a table and
    never actually say what's in it.

    Primary grouping is by predicted_category -- a small, fixed set (AUTH,
    NETWORK, HARDWARE, SECURITY, SYSTEM, APPLICATION, CONFIG, UNKNOWN, see
    ml/labeling_rules.py's CATEGORIES) the classifier pipeline already
    computes for exactly this purpose. Deliberately NOT `program` as the
    PRIMARY grouping (an earlier version of this function grouped by
    program directly, on the assumption it'd be a stable mnemonic like
    RouterOS's "interface,info") -- confirmed live as wrong for Cisco
    devices specifically: their `program` field holds the message's own
    raw per-event sequence number (e.g. "257310", "257316"), not a shared
    tag, which silently defeated the grouping entirely (two occurrences of
    the literal same condition, "%PLATFORM_ENV-1-PWR_RPS: Redundant power
    supply faulty...", came out as two separate one-off groups instead of
    being counted together). Not grouping by raw message text either, for
    the same underlying reason: Cisco/RouterOS syslog messages embed their
    own sequence number and timestamp in the message body itself, so
    exact-text grouping has the identical failure mode.

    A per-category secondary breakdown by `program` IS included (confirmed
    live as worth having: a bare category name like "UNKNOWN" tells a
    reader much less than knowing it's specifically "wireless,debug"
    chatter) -- but only for values that don't look like one of those raw
    per-event numbers (a plain digit string), so the original confirmed
    failure mode stays closed; a device whose `program` IS one of those
    numbers just gets no program breakdown for that group, same as before
    this addition."""
    if not hits:
        return ""
    groups: dict[str, dict] = {}
    for h in hits:
        key = h.predicted_category or "uncategorized"
        g = groups.setdefault(
            key,
            {"count": 0, "example": h.message.strip(), "reasons": set(), "severities": set(), "programs": Counter()},
        )
        g["count"] += 1
        g["reasons"].update(h.anomaly_reasons)
        g["severities"].add(h.severity)
        if h.program and not h.program.strip().isdigit():
            g["programs"][h.program.strip()] += 1
    ranked = sorted(groups.items(), key=lambda kv: kv[1]["count"], reverse=True)
    # Confirmed live as hard to read: the original version packed every
    # category into one run-on sentence, joined by " | ", with severity/
    # category/program all crammed into adjacent bracket pairs (e.g. "10x
    # [notice] UNKNOWN [wireless,debug x6, system,info x4]"). This renders
    # each category as its own short paragraph instead -- the frontend's
    # `.chat-bubble-text` already has `white-space: pre-wrap` set (see
    # index.css), so plain "\n"/"\n\n" here renders as real line breaks,
    # no frontend change needed.
    parts = []
    for category, g in ranked:
        severities = "/".join(sorted(g["severities"]))
        header = f"- {g['count']} {severities}-level {category} message(s)"
        if g["programs"]:
            top_programs = ", ".join(f"{p} x{c}" for p, c in g["programs"].most_common(3))
            header += f" (program: {top_programs})"
        lines = [header, f"  e.g. \"{_truncate(g['example'], 200)}\""]
        if g["reasons"]:
            lines.append(f"  Flagged as: {', '.join(sorted(g['reasons']))}")
        parts.append("\n".join(lines))
    devices = sorted({h.hostname for h in hits})
    device_label = devices[0] if len(devices) == 1 else f"{len(devices)} devices ({', '.join(devices[:5])}{', and more' if len(devices) > 5 else ''})"
    times = sorted(h.event_time for h in hits)

    def _fmt_ts(dt: datetime) -> str:
        # Drops the microseconds a raw .isoformat() would show (e.g.
        # "20:36:43.583000") -- confirmed live as noise a reader has to
        # visually filter out to find the actual time. These datetimes are
        # always UTC throughout this file (see the ClickHouse/OpenSearch
        # clients' own conventions), so labeling it explicitly here is
        # accurate, not an assumption.
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    # A single retrieved hit (routine, not an edge case -- OpenSearch only
    # ever indexes the ANOMALOUS lines within a window, not the whole
    # window's traffic) makes times[0] == times[-1]; confirmed live as
    # rendering the nonsensical "between 2026-...19:00:14 and
    # 2026-...19:00:14" otherwise, which reads as a glitch even though the
    # underlying single-line data is correct.
    when = f"at {_fmt_ts(times[0])}" if times[0] == times[-1] else f"between {_fmt_ts(times[0])} and {_fmt_ts(times[-1])}"
    breakdown = "\n\n".join(parts)
    return (
        f"Looked at {len(hits)} log line(s) for {device_label}, {when}.\n\n"
        f"{breakdown}\n\n"
        "Note: the on-device model didn't return a written explanation for this question, so this is a "
        "direct, fact-based summary built from the matching log lines below instead."
    )


async def ask(os_client: OpenSearch, ch_client, query: LogAssistantQuery, db: AsyncSession) -> AskResponse:
    # Folded into the one user message, not a separate system-role message
    # -- see _post_chat_sync's docstring: a system-role message hung this
    # exact model/Ollama combination for the old single-shot prompt. Not
    # re-verified for a tool-calling request specifically (no live Ollama
    # in this sandbox) -- if agent responses hang where plain "ask" didn't
    # used to, a system-role message is the first thing to rule back in.
    # The model has no system clock -- confirmed on net-flow: asked "this
    # week", it called list_devices with start=2024-10-01 (not even the
    # right year), an arbitrary guess rather than an actual last-7-days
    # window. Happened to still name the right device only because that
    # device has dominated event counts across the whole guessed range --
    # a time-relative question is not safe to trust without this anchor.
    now = datetime.now(timezone.utc)
    # Confirmed live: "give me same time but for yesterday" (a follow-up to
    # an "Explain this anomaly" question, source_ip + a narrow start/end
    # already set by the UI) silently left that explicit window unchanged
    # -- nothing downstream ever re-examines query.start/end against the
    # question's own text once they're set, so a day-shift request like
    # this had no path to take effect at all. Shifting here, once, before
    # anything else reads query.start/end, means every deterministic path
    # below (and the plain backfill-from-query.start/end for an open-ended
    # "explain this" question, which has no period-override of its own)
    # transparently sees the shifted window with no further changes needed
    # anywhere else. Gated on source_ip+start+end already being explicitly
    # set -- there's no existing window to shift otherwise, and a bare
    # count/ranking/listing question's OWN _detect_single_period-driven
    # override (which means something different for "yesterday": the full
    # midnight-to-midnight day, not a same-time-of-day shift) computes its
    # own absolute boundary independently of query.start/end regardless, so
    # this never conflicts with it.
    if query.source_ip and query.start and query.end:
        # Checked BEFORE the relative day-shift below -- an explicit
        # "between <date1> and <date2>" names a full replacement window,
        # a more specific signal than a relative shift, and the two never
        # both match the same real question anyway.
        window_override = _detect_explicit_window_override(query.question, now, query.start)
        if window_override:
            query = query.model_copy(update={"start": window_override[0], "end": window_override[1]})
        else:
            day_shift = _detect_relative_day_shift(query.question)
            if day_shift:
                shift = timedelta(days=day_shift)
                query = query.model_copy(update={"start": query.start - shift, "end": query.end - shift})
    # Confirmed live as a real gap: see ask_total_timeout_seconds' own
    # comment in config.py for the full incident (a multi-round tool-
    # calling exchange crossed nginx's 300s proxy_read_timeout even though
    # no single Ollama call exceeded ITS OWN ollama_timeout_seconds budget,
    # so nginx's blunt connection drop won the race instead of this app's
    # own clean, explained message). This deadline is wall-clock across the
    # WHOLE loop below, not reset per iteration.
    loop_deadline = time.monotonic() + settings.ask_total_timeout_seconds

    # "Other devices with the same behavior" (or "similar devices"/"same
    # issue"/"elsewhere") -- see _wants_other_devices and
    # _dominant_reason_from_answer's own comments for the confirmed-live
    # gap this closes. Needs a previous turn to refer back to at all;
    # with none, there's nothing to resolve "the same" against, so this
    # falls through to the normal loop exactly as if it had never run.
    if query.history and _wants_other_devices(query.question):
        reason = _dominant_reason_from_answer(query.history[-1].answer)
        if reason:
            all_rows = await asyncio.to_thread(anomaly_summary_service.list_device_summary, ch_client)
            excluded_ip = query.source_ip
            excluded_label = next(
                (r["hostname"] for r in all_rows if r["source_ip"] == excluded_ip), excluded_ip or "the original device",
            )
            other_rows = sorted(
                (r for r in all_rows if r["anomaly_reason"] == reason and r["source_ip"] != excluded_ip),
                key=lambda r: r["event_count"], reverse=True,
            )[:10]
            answer = _other_devices_plain_answer(reason, other_rows, excluded_label)
            log.info(
                "Log Assistant FORCE-RESOLVED an 'other devices' follow-up by parsing the previous "
                "answer's own text for the cited anomaly_reason, no model call at all: "
                "reason=%r excluded=%r -> %d other device(s)",
                reason, excluded_label, len(other_rows),
            )
            return AskResponse(answer=answer, sources=[], model=settings.ollama_chat_model)

    # See _unresolved_ranking_concept's docstring for what this covers: ANY
    # "which device/vendor has the most <concept>" question not already
    # handled by one of the 8 fixed anomaly_reason categories -- general by
    # construction, not a bypass tailored to one specific phrase. Only
    # commits to this path's answer once _resolve_concept_ranking has
    # actually verified a real, grounded keyword against real retrieved
    # messages; otherwise (None) this falls through to the normal
    # tool-calling loop below exactly as if it had never run.
    concept_question = _unresolved_ranking_concept(query.question, query.history)
    # Confirmed live: "top 10 devices with wireless disconnections today"
    # silently ignored "today" and answered all-time -- same single-period
    # detection the count-concept path below already does, skipped here too
    # if the question is a two-period COMPARISON (not supported by a single
    # ranking call; falls through to the normal loop like count-concept does).
    if concept_question and not _detect_comparison_periods(query.question, now):
        is_vendor = _wants_vendor_grouping(query.question)
        single_period_for_ranking = _detect_single_period(query.question, now)
        period_label, ranking_start, ranking_end = (
            single_period_for_ranking if single_period_for_ranking else (None, _ALL_TIME_START, now)
        )
        resolved = await _resolve_concept_ranking(os_client, ch_client, concept_question, is_vendor, ranking_start, ranking_end)
        if resolved:
            answer = _concept_ranking_plain_answer(
                resolved["rows"], is_vendor, resolved["keyword"], resolved["programs"], resolved["vendors"], period_label,
            )
            log.info(
                "Log Assistant FORCE-RESOLVED a concept ranking via semantic-search discovery + a "
                "grounded keyword, no full tool-calling round-trip: concept=%r keyword=%r programs=%r "
                "vendors=%r period=%r -> %s",
                concept_question, resolved["keyword"], resolved["programs"], resolved["vendors"], period_label,
                _truncate(json.dumps(resolved["rows"]), 1000),
            )
            return AskResponse(answer=answer, sources=[], model=settings.ollama_chat_model)

    # Same mechanism, generalized to a plain "how many <concept> happened"
    # question -- see _unresolved_count_concept's docstring. Scoped to at
    # most ONE named time period (or none, meaning all-time): a
    # two-period COMPARISON of a novel concept would need two separate
    # count_events calls, which the existing comparison-period machinery
    # further down already handles once a tool/keyword is known -- adding
    # that here too is unnecessary complexity for a case the normal loop,
    # now instructed to use semantic_search first (see _AGENT_INSTRUCTIONS),
    # can already attempt reasonably.
    count_concept_question = _unresolved_count_concept(query.question, query.history)
    if count_concept_question and not _detect_comparison_periods(query.question, now):
        single_period_for_concept = _detect_single_period(query.question, now)
        period_label, concept_start, concept_end = (
            single_period_for_concept if single_period_for_concept else (None, _ALL_TIME_START, now)
        )
        resolved = await _resolve_concept_count(
            os_client, ch_client, count_concept_question, concept_start, concept_end, source_ip=query.source_ip,
        )
        if resolved:
            answer = _concept_count_plain_answer(resolved["count"], resolved["keyword"], resolved["programs"], period_label, resolved["vendors"])
            log.info(
                "Log Assistant FORCE-RESOLVED a concept count via semantic-search discovery + a "
                "grounded keyword, no full tool-calling round-trip: concept=%r keyword=%r programs=%r "
                "vendors=%r period=%r -> %s",
                count_concept_question, resolved["keyword"], resolved["programs"], resolved["vendors"], period_label, resolved["count"],
            )
            return AskResponse(answer=answer, sources=[], model=settings.ollama_chat_model)

    # Third sibling to the ranking/count concept force-resolves just above
    # -- see _unresolved_listing_concept's own docstring for the confirmed
    # live gap this closes ("what are the recent authentication failures"
    # had the model guess a literal keyword, 'authentication failure', that
    # never matches the real stored wording, 'authentication ... failed').
    listing_concept_question = _unresolved_listing_concept(query.question, query.history)
    if listing_concept_question and not _detect_comparison_periods(query.question, now):
        single_period_for_listing = _detect_single_period(query.question, now)
        listing_period_label, listing_start, listing_end = (
            single_period_for_listing if single_period_for_listing else (None, _ALL_TIME_START, now)
        )
        resolved = await _resolve_concept_listing(
            os_client, ch_client, listing_concept_question, listing_start, listing_end, source_ip=query.source_ip,
        )
        if resolved:
            answer = _concept_listing_plain_answer(
                resolved["rows"], resolved["keyword"], resolved["programs"], resolved["vendors"],
                listing_period_label, resolved["truncated"],
            )
            log.info(
                "Log Assistant FORCE-RESOLVED a concept listing via semantic-search discovery + a "
                "grounded keyword, no full tool-calling round-trip: concept=%r keyword=%r programs=%r "
                "vendors=%r period=%r -> %d row(s)",
                listing_concept_question, resolved["keyword"], resolved["programs"], resolved["vendors"],
                listing_period_label, len(resolved["rows"]),
            )
            # Confirmed live: the UI's "Cited log lines" table showed "No
            # related log lines were found" even though the answer text
            # above lists real matching rows -- this force-resolve's own
            # rows just never got attached as `sources` (every OTHER path
            # that cites real log lines, semantic_search included, does).
            # The whole point of a listing answer is for the cited table to
            # show the same rows the text describes.
            return AskResponse(answer=answer, sources=_log_entries_to_hits(resolved["rows"]), model=settings.ollama_chat_model)

    # Plain "give me the logs <date qualifier>" with NO real topic/keyword
    # of its own -- confirmed live as a DIFFERENT, simpler shape than
    # _unresolved_listing_concept's "what are the recent <concept>" just
    # above: there's no keyword to discover via semantic search at all,
    # just a device + an explicit date-range qualifier (see
    # _resolve_log_listing_date_filter). Routing a keyword-less request
    # through _discover_concept_keyword's semantic search instead finds
    # whatever's merely common/recent FLEET-WIDE (confirmed live: 'sntp
    # change time', the single most common message type in this
    # deployment), not because it's relevant to the question -- there was
    # never a real topic to ground discovery against in the first place.
    #
    # Also handles a bare follow-up with no date qualifier OF ITS OWN (e.g.
    # "for the same device") by inheriting the PREVIOUS turn's date
    # qualifier -- same bare-follow-up-inherits-the-conversation's-existing-
    # intent pattern as every other force-resolve in this file, just
    # carrying forward a date filter instead of a ranking/count/listing
    # concept. query.source_ip itself never needs inheriting this way: the
    # frontend always sends the thread's currently-active filters on every
    # request, so it's already correct on THIS turn without looking at
    # history at all -- confirmed live as the actual missing piece: the
    # device filter was already being sent, just silently ignored.
    # Gated on an actual, successfully-PARSED date filter (either on this
    # question directly, or inherited from the previous turn's text) --
    # NOT on _wants_log_rows/_is_bare_followup word-count heuristics.
    # Confirmed live as necessary: "the same device one week befor this
    # date" is 8 words (over _is_bare_followup's <=5 threshold) and matches
    # none of _LOG_ROWS_MARKERS, yet it's exactly as clearly a date-scoped
    # listing request as the shorter ones -- a successfully-resolved,
    # unambiguous date pattern (an explicit DD-MM-YYYY date, or "N day(s)/
    # week(s) before/ago/back") is itself specific enough evidence of
    # intent, without needing either heuristic on top of it.
    date_filter = None
    if query.source_ip and not _wants_ranking(query.question) and not _wants_count(query.question):
        date_filter = _resolve_log_listing_date_filter(query.question, now, query.start, query.end)
        if (
            not date_filter and query.history and not _extract_concept(query.question)
            and not _wants_other_devices(query.question)
        ):
            prev = query.history[-1].question
            if not _wants_ranking(prev) and not _wants_count(prev):
                date_filter = _resolve_log_listing_date_filter(prev, now, query.start, query.end)
        if date_filter:
            listing_label, listing_date_start, listing_date_end = date_filter
            listing_response = await asyncio.to_thread(
                log_search_service.search_logs, ch_client, source_ip=query.source_ip,
                start=listing_date_start, end=listing_date_end, limit=_LISTING_CONCEPT_MAX_ROWS,
            )
            device_label = listing_response.items[0].hostname if listing_response.items else query.source_ip
            answer = _log_listing_plain_answer(
                listing_response.items, device_label, listing_label, listing_response.has_more,
            )
            log.info(
                "Log Assistant FORCE-RESOLVED a plain device log listing via an explicit date-range "
                "filter, no keyword discovery and no model call: source_ip=%r label=%r -> %d row(s)",
                query.source_ip, listing_label, len(listing_response.items),
            )
            return AskResponse(
                answer=answer, sources=_log_entries_to_hits(listing_response.items), model=settings.ollama_chat_model,
            )

    # Fully deterministic "explain this anomaly" path -- no model call at
    # all. User's own explicit choice, after asking directly why the Log
    # Assistant isn't consistent across every request: a small, CPU-only,
    # quantized model's own tool-routing judgment is the actual source of
    # the variance this whole file has been closing gaps in all session
    # (an invented argument name, an unnecessary extra tool call, a wrong
    # choice of which result to answer from) -- removing that judgment
    # entirely for this one well-defined, extremely common question shape
    # (source_ip + a narrow window from the UI's own "Explain this
    # anomaly" link -- never a ranking/count/listing/incidents question,
    # each of which has its own, different, already-deterministic
    # resolver above) guarantees the exact same reliable behavior on every
    # single request, not just "usually" once the model happens to choose
    # the right first tool call. Fetches via _fetch_window_hits (a plain
    # filter on source_ip/vendor/event_time, no ranking at all) rather
    # than semantic_search -- confirmed live as necessary, not optional:
    # semantic_search's hybrid relevance ranking is sensitive to the
    # question's exact wording even for this fixed window, and silently
    # dropped a real, relevant log line depending on phrasing alone (see
    # _fetch_window_hits's own comment for the confirmed live case). This
    # path's whole point is a deterministic explanation of a FIXED window
    # -- that means every real line in it, every time, regardless of how
    # the question happens to be worded.
    if (
        query.source_ip and query.start and query.end
        and not _wants_ranking(query.question) and not _wants_count(query.question)
        and not _wants_log_rows(query.question) and not _wants_incidents(query.question)
        and not _wants_breakdown(query.question) and not _wants_other_devices(query.question)
    ):
        explain_sub_query = LogAssistantQuery(
            question=query.question[:1000], source_ip=query.source_ip, vendor=query.vendor,
            start=query.start, end=query.end, limit=_wants_more_logs(query.question) or 10,
        )
        explain_hits = await _fetch_window_hits(os_client, explain_sub_query)
        if explain_hits:
            answer = _semantic_search_hits_plain_answer(explain_hits) or (
                "Real anomaly data was found for this window, but a clear summary couldn't be "
                "generated -- see the cited log lines below."
            )
            log.info(
                "Log Assistant FORCE-RESOLVED an explain-anomaly question via a deterministic "
                "window fetch, no model call and no relevance ranking at all: source_ip=%r "
                "window=%s..%s -> %d hit(s)",
                query.source_ip, query.start, query.end, len(explain_hits),
            )
            return AskResponse(answer=answer, sources=explain_hits, model=settings.ollama_chat_model)
        note = await build_coverage_note(ch_client, explain_sub_query, explain_hits)
        if note:
            # Confirmed live as a real, reproduced dead end: the user asked
            # a direct, reasonable follow-up ("more info first 10 logs")
            # after this exact note and got the IDENTICAL "haven't been
            # indexed yet" note a second time, with no path through this
            # feature to ever actually see the real data -- build_coverage_
            # note's own non-None return already means REAL matching rows
            # were confirmed to exist in ClickHouse (see its own
            # total_count==0 -> None branch); the only reason OpenSearch
            # came back empty is indexer lag/scope, not a genuine absence
            # of data. log_search_service.search_logs queries ClickHouse
            # DIRECTLY, with zero dependency on the OpenSearch index being
            # caught up -- falling back to it here turns a dead end into a
            # real, grounded answer instead of repeating the same
            # diagnostic note and sending the user elsewhere to look
            # themselves.
            fallback_rows = await asyncio.to_thread(
                log_search_service.search_logs, ch_client, source_ip=query.source_ip, vendor=query.vendor,
                start=query.start, end=query.end, limit=_LISTING_CONCEPT_MAX_ROWS,
            )
            if fallback_rows.items:
                device_label = fallback_rows.items[0].hostname
                when_label = f"between {query.start.strftime('%Y-%m-%d %H:%M:%S')} and {query.end.strftime('%Y-%m-%d %H:%M:%S')} UTC"
                answer = (
                    f"{note}\n\nShowing the raw data directly from ClickHouse instead (unranked, not "
                    f"semantically filtered -- that needs the index this window isn't in yet):\n\n"
                    + _log_listing_plain_answer(fallback_rows.items, device_label, when_label, fallback_rows.has_more)
                )
                log.info(
                    "Log Assistant fell back to a direct ClickHouse fetch after an empty OpenSearch "
                    "result with confirmed real data (indexer lag) -- source_ip=%r window=%s..%s -> "
                    "%d row(s)",
                    query.source_ip, query.start, query.end, len(fallback_rows.items),
                )
                return AskResponse(
                    answer=answer, sources=_log_entries_to_hits(fallback_rows.items), model=settings.ollama_chat_model,
                )
            return AskResponse(answer=note, sources=[], model=settings.ollama_chat_model)
        return AskResponse(answer="No related log lines were found.", sources=[], model=settings.ollama_chat_model)

    # A new capability, not a bug-fix retrofit -- built deterministic from
    # the start rather than waiting for a live incident to show the model
    # mishandling its own tool result, the same lesson every other force-
    # resolve shortcut in this file already learned the hard way.
    if _wants_incidents(query.question):
        single_period_for_incidents = _detect_single_period(query.question, now)
        if single_period_for_incidents:
            _, incident_start, incident_end = single_period_for_incidents
        else:
            incident_start, incident_end = now - timedelta(hours=24), now
        incident_vendors = _vendors_mentioned_in(query.question, await _real_vendor_names(ch_client))
        incident_args = {"start": incident_start.isoformat(), "end": incident_end.isoformat()}
        if len(incident_vendors) == 1:
            incident_args["vendor"] = incident_vendors[0]
        result, _ = await _execute_tool(
            "correlated_incidents", incident_args, os_client, ch_client, db, query.question,
        )
        answer = _incidents_plain_answer(result)
        log.info(
            "Log Assistant FORCE-RESOLVED correlated incidents, no full tool-calling round-trip: "
            "start=%s end=%s vendors=%r -> %d incident(s)",
            incident_start, incident_end, incident_vendors, len(result.get("incidents") or []),
        )
        return AskResponse(answer=answer, sources=[], model=settings.ollama_chat_model)

    history_block = _format_history(query.history)
    opening = (
        f"{_SYSTEM_PROMPT}\n\n{_AGENT_INSTRUCTIONS}\n\nThe current date/time is "
        f"{now.strftime('%Y-%m-%dT%H:%M:%S')} UTC. Precomputed start/end values for common time "
        f"periods (copy the matching pair exactly, do not recompute):\n{_relative_time_ranges_hint(now)}"
        + (f"\n\n{history_block}" if history_block else "")
        + f"\n\n---\n\nQuestion: {query.question}"
    )
    if query.source_ip or query.vendor or query.start or query.end:
        opening += (
            f"\n\n(The user also set these filters as a starting hint -- a tool call that honors "
            f"them, where relevant to the question, is appropriate: source_ip={query.source_ip}, "
            f"vendor={query.vendor}, start={query.start}, end={query.end})"
        )
    messages: list[dict] = [{"role": "user", "content": opening}]
    sources: list[LogHit] = []
    needs_multiple = _needs_multiple_data_points(query.question)
    comparison_periods = _detect_comparison_periods(query.question, now)
    # Mutually exclusive with comparison_periods by construction (2+ matches
    # vs. exactly 1) -- only meaningful when comparison_periods is None.
    single_period = _detect_single_period(query.question, now)
    # Gates the wrong-tool-redirect and force-resolve guards below (NOT the
    # count_events-correction overrides themselves, which stay unconditional
    # -- correcting a count_events call's own date math is always safe
    # regardless of question phrasing). Requires a POSITIVE signal that the
    # question actually wants a count -- explicit counting language, a
    # comparison, or being a bare follow-up with no topical content of its
    # own -- rather than just the absence of a "wants rows" phrase; see
    # _is_bare_followup's docstring for why a negative-only exclusion list
    # already proved insufficient once.
    #
    # A third instance of that exact lesson, confirmed live on net-flow:
    # "top noisiest device today" is 4 words, so _is_bare_followup's
    # word-count heuristic calls it bare -- but it has real, standalone
    # ranking intent of its own ('top'/'noisiest'), not a topic-free
    # continuation like "and yesterday?". enforce_count_tool fired anyway,
    # and the force-resolve backstop below answered with "the hostname
    # ...today is 0" -- a device carried over from unrelated earlier
    # conversation history, not even a ranking result, for a question that
    # should have gone to list_devices/anomaly_summary entirely. Excluded
    # unconditionally, the same way _wants_log_rows already is: a ranking
    # question is never this gate's job, regardless of which positive
    # signal (count language, comparison, or bare word count) would
    # otherwise have triggered it -- see _wants_ranking and the
    # _detect_anomaly_reason-based forcing mechanism below, which is the
    # actual right place for ranking intent to be handled.
    #
    # A fourth instance, confirmed live: "what is happening today" is 4
    # words with no ranking/count/log-rows marker of its own, so bare
    # word count was again the only signal left, and the answer was "the
    # count of events for the whole network... is 179723" -- real,
    # grounded, and a complete miss of what a vague status/overview
    # question like this actually wants. Excluded the same way, for the
    # same reason -- see _wants_incidents and the correlated_incidents
    # force-resolve shortcut below, the actual right place for this intent.
    enforce_count_tool = bool(
        (comparison_periods or single_period)
        and not _wants_log_rows(query.question)
        and not _wants_ranking(query.question)
        and not _wants_incidents(query.question)
        and (needs_multiple or _wants_count(query.question) or _is_bare_followup(query.question))
    )
    # Same idea as enforce_count_tool, for "which device/vendor has the most
    # <anomaly type>" questions -- see _detect_anomaly_reason's docstring
    # for the confirmed net-flow incident this closes.
    forced_anomaly_reason = _detect_anomaly_reason(query.question, query.history)
    anomaly_reason_resolved = False
    periods_resolved = False
    data_tool_calls = 0
    # Separate from data_tool_calls (which counts every ATTEMPT, including
    # one that comes back {"error": ...} -- an invalid anomaly_summary
    # reason or aggregate_events group_by, say): this counts only calls
    # that actually returned usable data. Confirmed as a real distinction,
    # not a redundant one: the zero_tool_nudged check below originally used
    # data_tool_calls == 0 and never fired for the exact case it was built
    # for, because the model's FIRST attempt (anomaly_summary with an
    # invalid reason) had already incremented data_tool_calls to 1 despite
    # producing zero real data.
    successful_tool_calls = 0
    grounded_counts: set[int] = set()
    known_identifiers: set[str] = _identifiers_from_history(query.history)
    # Separate from known_identifiers (which deliberately mixes in history so
    # a bare follow-up can inherit a device from an earlier turn) -- this
    # tracks ONLY identifiers a list_devices call actually returned THIS
    # turn, so a device-listing answer can be checked against exactly what
    # was just fetched, not anything merely mentioned earlier in the thread.
    # See the grounding check below for the confirmed incident this guards:
    # "which devices have anjar in the name" correctly called
    # list_devices(hostname='anjar') and got back 4 real matches, but the
    # model's final answer added 5 more devices straight out of an EARLIER,
    # differently-scoped turn's candidate list.
    list_devices_results_this_turn: set[str] = set()
    # Confirmed live, immediately after deploying _annotate_resolved_reason's
    # caveat (12ac03a): the tool result's own "note" field DID contain the
    # Ethernet-only disclosure, but the model's final answer dropped it
    # entirely and stated the number as if it were a confirmed wireless
    # count. The exact same "prompting alone isn't reliable" lesson this
    # whole file is built around -- a note handed to the model is not the
    # same as the model actually relaying it. Tracked here so the final
    # answer gets the caveat appended deterministically if the model didn't
    # already include it, the same pattern as every other grounding check
    # in this function.
    interface_flapping_caveat_needed = False
    # Separate from anomaly_reason_resolved (which means "we know the right
    # reason/tool", set the moment that's decided -- possibly in the SAME
    # iteration that then goes on to actually execute it) -- this tracks
    # whether anomaly_summary has actually RUN this turn, so the refusal
    # guard below can tell "the call about to happen is the first real one"
    # from "a repeat". Confirmed as a real, reproduced cost on net-flow, not
    # just a theoretical one: after a tool-less force-resolve already
    # returned the real, grounded ranking, the model called anomaly_summary
    # a THIRD time anyway (ignoring the "do not call any tool again"
    # instruction) -- nothing stopped it from executing again, costing
    # another full round-trip to a slow CPU-only LLM on top of the two
    # already spent, and the request timed out in the UI before ever
    # reaching a final answer. count_events already refuses a repeat call
    # once periods_resolved -- this closes the identical gap for
    # anomaly_summary.
    anomaly_summary_executed_this_turn = False
    nudged = False
    # Confirmed live as a distinct, general failure mode -- not specific to
    # any one question topic: given a tool-calling nudge, the model
    # sometimes NARRATES an intention ("I will call the list_devices
    # tool...") in plain text instead of ever emitting a real tool_calls
    # field, then stops without completing either a real call or a real
    # answer. Unlike the fabrication case _TOOL_NAMES/claimed_identifiers
    # guards against (a confident, specific, invented claim), this one
    # often makes no identifiable claim at all, so that check doesn't catch
    # it either -- it's simply an incomplete, unhelpful response. Gives the
    # model ONE chance to actually execute a real tool call before
    # accepting whatever it said as final, same bounded-retry pattern as
    # `nudged` above (not an unconditional nudge on every zero-tool
    # response -- that would add a costly extra round-trip on this
    # CPU-only model to perfectly fine conversational answers that
    # correctly needed no tool at all, e.g. a plain refusal or a greeting).
    zero_tool_nudged = False
    # Updated on every tool call attempt this turn, including a wrong-tool
    # one that got redirected -- a best-effort filter hint for the hard
    # backstop below, when the model gives up calling tools altogether
    # before periods_resolved is ever reached.
    attempted_filter_args: dict = {}

    for _ in range(MAX_TOOL_ITERATIONS):
        # See loop_deadline's own comment: this caps the PER-CALL timeout to
        # whatever's actually left of the whole-loop budget, and gives up
        # cleanly -- our own explained message, not nginx's blunt drop --
        # once there isn't enough left for another call to be worthwhile.
        remaining_budget = loop_deadline - time.monotonic()
        if remaining_budget < _MIN_REMAINING_SECONDS_FOR_ANOTHER_CALL:
            log.info(
                "Log Assistant ask() stopped before nginx's timeout could: %.1fs left of the %.0fs "
                "total budget, not enough for another Ollama call.",
                remaining_budget, settings.ask_total_timeout_seconds,
            )
            return AskResponse(
                answer=(
                    "This question needed more back-and-forth with the model than there was time "
                    "for -- try a narrower or more specific question, or try again (the server may "
                    "be under load right now)."
                ),
                sources=sources, model=settings.ollama_chat_model,
            )
        try:
            body = await asyncio.to_thread(
                _post_chat_sync,
                f"{settings.ollama_url}/api/chat",
                {
                    "model": settings.ollama_chat_model,
                    "messages": messages,
                    "tools": TOOL_DEFINITIONS,
                    "stream": False,
                    # Bounds worst-case generation time -- see config.py's
                    # ollama_num_predict comment for why this matters on
                    # CPU-only hardware independent of any other contention.
                    "options": {
                        "num_predict": settings.ollama_num_predict,
                        "num_thread": settings.ollama_chat_num_thread,
                    },
                },
                min(settings.ollama_timeout_seconds, remaining_budget),
            )
            message = body["message"]
        except (httpx.HTTPError, KeyError, ValueError):
            # Confirmed live as a real gap: two upstream 502s ~19s apart,
            # both raised from this exact call with no try/except around
            # it at all -- unlike _choose_concept_keyword's OWN call to
            # _post_chat_sync (see its try/except just above in this
            # file), which already degrades gracefully instead of letting
            # a real Ollama-side failure propagate. The loop_deadline
            # check just above this handles only "not enough budget left
            # to even TRY another call" with a clean, explained message;
            # an actual per-call failure (a genuine httpx timeout/connect
            # error hitting `min(ollama_timeout_seconds, remaining_budget)`,
            # or a malformed/non-JSON response -- KeyError/ValueError,
            # same exception set the API route's own _UPSTREAM_ERRORS
            # catches) had no equivalent handling here at all, so it
            # propagated straight out of ask() into the route's generic
            # 502 -- a bare "Log Assistant backend error: " with
            # potentially no message at all (httpx timeouts often
            # construct with an empty string), instead of the same kind
            # of friendly, actionable message the budget-exhausted case
            # already gives.
            log.exception("Log Assistant: Ollama chat call failed, giving up cleanly for this request")
            return AskResponse(
                answer=(
                    "The model backend didn't respond in time or returned something unexpected -- "
                    "try again in a moment (the server may be briefly overloaded), or try a narrower "
                    "question."
                ),
                sources=sources, model=settings.ollama_chat_model,
            )
        tool_calls = message.get("tool_calls")
        if not tool_calls:
            answer = message["content"]
            # Same tool-less-fabrication risk as the count/period case below,
            # reproduced live for this question shape specifically: asked
            # "...with wireless disconnections" right after an identically-
            # shaped prior turn, the model answered with NO tool call at all,
            # just restating the previous turn's device/number from the
            # conversation history text. Force-resolve the real answer
            # ourselves rather than trust a retry to happen.
            if forced_anomaly_reason and not anomaly_reason_resolved:
                anomaly_reason_resolved = True
                is_vendor = _wants_vendor_grouping(query.question)
                result, _ = await _execute_tool(
                    "anomaly_summary",
                    {"reason": forced_anomaly_reason, "group_by": "vendor" if is_vendor else "device"},
                    os_client, ch_client, db, query.question,
                )
                data_tool_calls += 1
                successful_tool_calls += 1
                anomaly_summary_executed_this_turn = True
                grounded_counts |= _grounded_counts_from_result("anomaly_summary", result)
                known_identifiers |= _identifiers_from_result("anomaly_summary", result)
                log.info(
                    "Log Assistant FORCE-RESOLVED anomaly reason ranking after a tool-less answer "
                    "(answering directly, skipping a further model round-trip given this question "
                    "shape's confirmed latency/timeout cost): reason=%s -> %s",
                    forced_anomaly_reason, _truncate(json.dumps(result), 1000),
                )
                answer = _anomaly_summary_plain_answer(result)
                if result.get("reason") == "interface_flapping":
                    answer += f"\n\n({_INTERFACE_FLAPPING_CAVEAT})"
                if single_period or comparison_periods:
                    answer += f"\n\n({_ANOMALY_SUMMARY_ALL_TIME_CAVEAT})"
                return AskResponse(answer=answer, sources=sources, model=settings.ollama_chat_model)
            # Confirmed on net-flow: the wrong-tool redirect above works,
            # but only AS FAR AS forcing a retry -- if the model, instead of
            # retrying with count_events, just gives a tool-less final
            # answer anyway, nothing stopped it from stating a NUMBER THAT
            # NO TOOL EVER RETURNED, not even a misattributed real one. That
            # answer's grounded_counts is empty (no tool call succeeded this
            # turn), and the grounding check below has its own condition
            # (`grounded_counts and ...`) short-circuit to False when empty
            # -- so the single worst case, total fabrication with zero real
            # data behind it, is exactly the one case that check couldn't
            # catch. Since comparison_periods/single_period means we
            # already know the exact boundaries needed, there's no reason
            # to keep hoping the model gets there itself: force-resolve
            # right here, using whatever device/filter hint its own
            # (possibly wrong-tool) attempts this turn provided, falling
            # back to conversation history, then hand it the real numbers
            # and require it to just restate them.
            if enforce_count_tool and not periods_resolved:
                periods_resolved = True
                filter_args = await _sanitize_equality_filters(
                    _filter_args_for_period_override(query, attempted_filter_args), query.question, ch_client,
                )
                # The known_identifiers sweep is a last resort, deliberately NOT
                # consulted when source_ip/vendor already scope this query: the
                # same thread-wide, unordered-set ambiguity Test 7 fixed for a
                # bare follow-up's PRIMARY identifier choice still applies here
                # one layer down (next(iter(...)) can surface ANY identifier
                # ever mentioned in the thread, including an unrelated one from
                # a much earlier turn) -- confirmed live in Test 12 ("and this
                # week?" with an explicit UI source_ip filter already active):
                # adding an unrelated hostname on top of an already-sufficient
                # source_ip would have formed an impossible AND, forcing a false
                # zero on what should have been a real, non-zero count.
                hostname_hint = filter_args.get("hostname")
                if not hostname_hint and not filter_args.get("source_ip") and not filter_args.get("vendor"):
                    hostname_hint = next(iter(known_identifiers), None)
                periods_to_resolve = comparison_periods or [single_period]
                labeled_counts = []
                hostname_resolution_note = None
                for label, period_start, period_end in periods_to_resolve:
                    count, hostname_hint, note = await _count_events_resolving_hostname(
                        ch_client,
                        hostname=hostname_hint,
                        source_ip=filter_args.get("source_ip"),
                        vendor=filter_args.get("vendor"),
                        severity=filter_args.get("severity"),
                        program=filter_args.get("program"),
                        keyword=filter_args.get("keyword"),
                        only_anomalies=_parse_tool_bool(filter_args.get("only_anomalies")),
                        start=period_start,
                        end=period_end,
                    )
                    hostname_resolution_note = hostname_resolution_note or note
                    labeled_counts.append({"period": label, "count": count})
                    grounded_counts.add(count)
                    data_tool_calls += 1
                    successful_tool_calls += 1
                if hostname_hint:
                    known_identifiers.add(hostname_hint)
                    filter_args["hostname"] = hostname_hint
                # Answered directly, bypassing a further model round-trip
                # entirely -- see _period_override_plain_answer's docstring
                # for the confirmed live incident this closes: handing this
                # back to the model as a "state this exactly, don't call
                # again" instruction (the previous approach) still let it
                # invent an untrue keyword scope on top of an otherwise
                # real, grounded number, the same "prompting alone isn't
                # enough" lesson _anomaly_summary_plain_answer already drew
                # for a different tool -- and here the false claim was about
                # the number's SCOPE, not its value, so the existing count-
                # claim grounding check (which only verifies a claimed
                # NUMBER appears in grounded_counts) could never have caught
                # it either way.
                answer = _period_override_plain_answer(filter_args, labeled_counts, comparison_periods, hostname_resolution_note)
                # Logs the actual filter_args/hostname_hint used, same reasoning
                # as the other two overrides' logging fix -- this exact gap made
                # Test 12 unverifiable from the log alone (no way to tell whether
                # hostname_hint silently added a wrong device on top of the
                # explicit source_ip filter already in play).
                log.info(
                    "Log Assistant FORCE-RESOLVED period(s) after a tool-less answer: "
                    "filter=%s hostname_hint=%s -> %s",
                    filter_args, hostname_hint, labeled_counts,
                )
                return AskResponse(answer=answer, sources=sources, model=settings.ollama_chat_model)
            # Confirmed on net-flow: a comparison question got "answered"
            # after a single tool call, with the second data point invented
            # out of nothing. Rather than trust the model's own judgment
            # that it's done, a comparison-phrased question is refused a
            # final answer until it has actually gone back for a second
            # real data point -- once, not in a retry loop, so a model that
            # ignores the nudge still gets an answer rather than hanging.
            if needs_multiple and data_tool_calls < 2 and not nudged:
                nudged = True
                messages.append(message)
                messages.append({
                    "role": "user",
                    "content": (
                        "This question compares multiple things (devices, time periods, etc.), but "
                        "you've only retrieved ONE real data point so far. Call the appropriate tool "
                        "AGAIN for the other item/period before answering -- do not guess, estimate, or "
                        "reuse the first number for the second item."
                    ),
                })
                continue
            if (
                successful_tool_calls == 0 and not zero_tool_nudged
                and (
                    _wants_ranking(query.question) or _wants_count(query.question)
                    or _wants_log_rows(query.question)
                    or single_period or comparison_periods or needs_multiple
                )
            ):
                # Gated on the question's own shape actually needing real
                # data (same ranking/count/rows markers used elsewhere in
                # this file) -- a vague or conversational question that
                # genuinely needs no tool must not pay for an extra,
                # expensive round-trip on this CPU-only model just because
                # it happened not to call one.
                #
                # single_period/comparison_periods/needs_multiple added as
                # their own, independent positive signals -- confirmed live
                # on net-flow as a real gap, not hypothetical: "what about
                # the devices that showed wireless disconnections today" has
                # none of the three marker-based signals above (no
                # "most"/"top", no "how many", no "show me"), so this nudge
                # never fired when the model skipped tool-calling entirely
                # and answered with two fully invented per-device counts
                # (123, 456) -- no tool call at all, so grounded_counts was
                # empty and the count-claim grounding check below never even
                # ran (its own condition requires grounded_counts to be
                # non-empty, same gap _TOOL_NAMES/claimed_identifiers exists
                # to cover for a narrated-fake-trace answer, but that check
                # only fires when the answer names an identifier-shaped
                # token, not a bare number). single_period/comparison_periods
                # are already deterministic, general evidence this question
                # concerns real, time-scoped log data -- not another narrow
                # per-phrase marker list, which this file has already had to
                # extend three times over for the same underlying reason
                # (_wants_log_rows, then the topical/semantic_search
                # exclusion, then _wants_ranking in enforce_count_tool).
                zero_tool_nudged = True
                messages.append(message)
                messages.append({
                    "role": "user",
                    "content": (
                        "You haven't actually executed any tool this turn -- describing a tool call in "
                        "words is not the same as calling it, and gives an answer with no real data "
                        "behind it. This question needs real data: call the appropriate tool NOW using "
                        "the actual function-calling mechanism, not a description of it. Only give a "
                        "plain-text final answer once you've done that, or if you're certain no tool "
                        "can answer this."
                    ),
                })
                continue
            claims = _extract_count_claims(answer, known_identifiers) - _requested_limit_numbers(query.question)
            if grounded_counts and claims and not claims.issubset(grounded_counts):
                # The model stated a count that doesn't match anything a tool
                # actually returned this turn -- surfaced visibly rather than
                # presented with the same confidence as a verified number,
                # since prompting alone hasn't reliably prevented this (see
                # module comment above MAX_TOOL_ITERATIONS for the incident
                # that prompted this check).
                answer += (
                    "\n\n(Note: at least one number above doesn't match the raw data this answer's "
                    "tool calls actually returned -- double-check it before relying on it.)"
                )
            if data_tool_calls == 0:
                # Confirmed live as a new, distinct failure mode from every
                # other grounding check above: with no forced override in
                # play (a plain, undetected question), the model fabricated
                # an ENTIRE fake ReAct trace in its own prose -- "I will call
                # the tool `list_devices`... Here is the tool call: ...
                # The result is: <device name>" -- without ever emitting a
                # real tool_calls field. Nothing executed, data_tool_calls
                # stayed 0, and neither check above catches it: there's no
                # number for the count-claim check to flag, and
                # list_devices_results_this_turn is empty precisely because
                # nothing real ran. The device/value named is 100%
                # invented. _TOOL_NAMES excludes the tool names themselves
                # (e.g. 'list_devices') from being mistaken for a claimed
                # device -- they're exactly what a narrated fake trace like
                # this mentions. known_identifiers still includes anything
                # genuinely established in conversation HISTORY (a real
                # tool call from an earlier turn), so only a claim with
                # zero grounding anywhere, not just this turn, is flagged.
                claimed_identifiers = {
                    tok for raw_tok in _IDENTIFIER_TOKEN_RE.findall(answer)
                    for tok in (_strip_trailing_punctuation(raw_tok),)
                    if _looks_like_identifier_token(tok) and tok not in known_identifiers and tok not in _TOOL_NAMES
                }
                if claimed_identifiers:
                    answer += (
                        "\n\n(Note: no tool was actually called for this question -- the value(s) "
                        f"mentioned above ({', '.join(sorted(claimed_identifiers))}) may be fabricated "
                        "rather than drawn from real data; double-check before relying on it.)"
                    )
            if list_devices_results_this_turn:
                # Same idea, for device NAMES instead of counts. Confirmed on
                # net-flow: "which devices have anjar in the name" correctly
                # called list_devices(hostname='anjar') and got back 4 real
                # matches, with the tool result's own note explicitly saying
                # "these are the ONLY devices... do not add any other device
                # mentioned earlier in this conversation" -- the model still
                # added 5 more devices straight out of an EARLIER, differently
                # -scoped turn's candidate list anyway. The instruction alone
                # didn't survive against salient prior context, same lesson as
                # the count-claim check above. this_turn_result_tokens excludes
                # anything that's actually part of a name THIS turn's call
                # returned, so a legitimately-repeated device isn't flagged --
                # only a leftover from strictly earlier in the thread is.
                this_turn_result_tokens = {
                    tok for name in list_devices_results_this_turn
                    for tok in _IDENTIFIER_TOKEN_RE.findall(name)
                }
                stale_identifiers = _identifiers_from_history(query.history) - this_turn_result_tokens
                mentioned_stale = {ident for ident in stale_identifiers if ident.lower() in answer.lower()}
                if mentioned_stale:
                    answer += (
                        "\n\n(Note: this answer mentions something that isn't part of this turn's "
                        f"actual device search result ({', '.join(sorted(mentioned_stale))}) -- it may be "
                        "left over from earlier in this conversation; double-check before relying on it.)"
                    )
            # Confirmed live: the model's final answer dropped the Ethernet-
            # only disclosure even though the tool result it was handed
            # explicitly contained it (see interface_flapping_caveat_needed's
            # own comment) -- appended deterministically rather than trusted
            # to the model's own prose, unless it already said so itself.
            if interface_flapping_caveat_needed and "RouterOS Ethernet" not in answer:
                answer += f"\n\n({_INTERFACE_FLAPPING_CAVEAT})"
            # Confirmed live: "what about ethernet flapp[ing]" called
            # semantic_search, got back 10 real hits (logged, and shown to
            # the user as "Cited log lines"), but the model's own follow-up
            # text response -- message["content"] -- came back as an empty
            # string. None of the shape-specific force-resolves above fire
            # for this question (it's not anomaly-reason-shaped, not a
            # count/period override, not a multi-period comparison), so
            # `answer` reached this point still blank and was returned to
            # the user as a literally empty "Answer" with nothing to explain
            # why. A blank response is strictly worse than saying nothing
            # useful was generated -- at minimum say so, and point at the
            # cited log lines when there are any, rather than presenting an
            # empty answer as if it were a deliberate "nothing found".
            if not answer.strip():
                # Builds a real, grounded summary directly from the hits
                # already in hand -- see _semantic_search_hits_plain_
                # answer's own docstring -- rather than only ever telling
                # the user to go look at the cited log lines themselves.
                answer = _semantic_search_hits_plain_answer(sources) or (
                    "The assistant didn't produce an answer for this question -- try rephrasing it or "
                    "being more specific."
                )
            return AskResponse(answer=answer, sources=sources, model=settings.ollama_chat_model)

        messages.append(message)
        for call in tool_calls:
            fn = call["function"]
            arguments = fn.get("arguments") or {}
            attempted_filter_args.update(
                {k: v for k, v in arguments.items() if k not in ("start", "end", "limit", "phrase") and v}
            )

            # Confirmed on net-flow: "show me warning logs ... yesterday" (an
            # explicit row-listing request, not a count -- enforce_count_tool
            # is correctly False for it) got search_logs called with
            # start==end for "yesterday", the exact zero-width-window bug
            # already fixed for count_events -- but that fix only ever
            # corrected count_events's own arguments. search_logs and
            # semantic_search take the identical start/end arguments and are
            # equally vulnerable to the same unreliable date arithmetic;
            # nothing was correcting theirs. count_events is excluded here
            # since it already gets its own, more thorough override below
            # (which also fetches/labels the result, not just the dates).
            if single_period and not comparison_periods and fn["name"] in ("search_logs", "semantic_search", "list_devices"):
                _, period_start, period_end = single_period
                fmt = "%Y-%m-%dT%H:%M:%S"
                arguments["start"] = period_start.strftime(fmt)
                arguments["end"] = period_end.strftime(fmt)

            # Confirmed live: an "Explain this anomaly" request (source_ip
            # and a 25-minute start/end window pre-filled by the UI's
            # explainLink(), see AnomalyWindows.tsx) had the model call
            # semantic_search with NEITHER -- just a bare keyword and an
            # invented, non-schema "description" argument. With no time or
            # device scope at all, the search matched whatever best fit the
            # keyword ANYWHERE in the whole index, returning log lines from
            # unrelated devices three weeks earlier instead of anything
            # from the actual flagged window. The opening prompt already
            # tells the model about these filters (see `opening`'s own
            # construction above), phrased as a hint ("...is appropriate")
            # -- exactly the "prompting alone isn't enough" failure mode
            # this file has had to fix deterministically everywhere else,
            # now confirmed for this path too. Backfills only what the
            # model's own call left out (never overrides a value the model
            # DID choose to set itself, e.g. a legitimate different-device
            # follow-up), same philosophy as _sanitize_equality_filters'
            # device->hostname promotion. Scoped to the same tool names as
            # the single_period override just above, for the same reason
            # (count_events/aggregate_events already have their own,
            # separate handling elsewhere) -- EXCEPT that's only true for
            # the single_period/comparison_periods override branches below,
            # which detect a relative-time PHRASE in the question itself
            # ("today", "yesterday"). Confirmed as a real, live gap for a
            # question with NO such phrase (its start/end came from the
            # UI's explicit filter instead): after a correctly
            # source_ip-scoped semantic_search returned real hits, the
            # model's own count_events follow-up (reusing a narrower
            # start/end window copied from those real hit timestamps, for
            # an "exact count" in its final answer) dropped source_ip
            # entirely, fell through both override branches untouched, and
            # reached _execute_tool's plain path with no backfill at all --
            # silently counting the whole network (153) instead of the one
            # device asked about (the correct count: 5), then stated in the
            # final answer as if it specifically described that device.
            # aggregate_events has no deterministic override of its own at
            # all, so it had this same gap unconditionally. Both added here.
            if fn["name"] in ("search_logs", "semantic_search", "list_devices", "count_events", "aggregate_events"):
                if query.source_ip and not _is_real_filter_value(arguments.get("source_ip")):
                    arguments["source_ip"] = query.source_ip
                if query.vendor and not _is_real_filter_value(arguments.get("vendor")):
                    arguments["vendor"] = query.vendor
                if not arguments.get("start") and not arguments.get("end") and query.start and query.end:
                    fmt = "%Y-%m-%dT%H:%M:%S"
                    arguments["start"] = query.start.strftime(fmt)
                    arguments["end"] = query.end.strftime(fmt)

            if forced_anomaly_reason and not anomaly_reason_resolved and fn["name"] != "anomaly_summary":
                # Confirmed on net-flow: asked "which device has the most
                # <anomaly type>", the model called list_devices with a
                # hostname carried over from conversation history instead --
                # a real, executable tool call, but for the wrong question.
                # Refuse it and force a retry with the right tool, same
                # pattern as the count_events wrong-tool-redirect below.
                result = {
                    "error": (
                        f"This question asks which device/vendor has the most '{forced_anomaly_reason}' "
                        f"anomalies -- call anomaly_summary with reason='{forced_anomaly_reason}' for "
                        f"this, not {fn['name']}."
                    ),
                }
                hits = []
                log.info(
                    "Log Assistant tool call REDIRECTED (wrong tool for an anomaly-reason ranking "
                    "question): %s(%s) -> forcing anomaly_summary(reason=%s)",
                    fn["name"], arguments, forced_anomaly_reason,
                )
                messages.append({"role": "tool", "content": json.dumps(result)})
                continue

            if forced_anomaly_reason and not anomaly_reason_resolved and fn["name"] == "anomaly_summary":
                # Trust our own deterministic resolution over whatever
                # phrasing the model itself passed as `reason` -- it's
                # already been resolved once (including via the synonym
                # fallback _resolve_anomaly_reason's own word-overlap
                # matching alone wouldn't have caught), so there's no reason
                # to let the model's own, possibly-different reason argument
                # override it. group_by/limit are left as the model chose.
                arguments["reason"] = forced_anomaly_reason
                anomaly_reason_resolved = True

            if enforce_count_tool and not periods_resolved and fn["name"] != "count_events":
                # Confirmed on net-flow: even with comparison_periods/
                # single_period correctly identifying this as a "count over
                # a known period" question, the model sometimes picks a
                # DIFFERENT tool entirely instead of count_events -- one run
                # called semantic_search with phrase='yesterday' and no
                # device filter, got back 10 unrelated log lines from random
                # other devices, and reported "10 events yesterday" as if
                # that were a real count for the device actually being
                # asked about. Neither override above can catch this since
                # they only intercept count_events calls. Refusing any other
                # tool here forces a retry at count_events specifically,
                # with a concrete device hint pulled from conversation
                # history when one is available.
                hinted = next(iter(_identifiers_from_history(query.history)), None)
                result = {
                    "error": (
                        f"This question asks for an exact count over a specific time period -- call "
                        f"count_events for this, not {fn['name']}."
                        + (f" The device being discussed is {hinted} -- use that as the hostname filter."
                           if hinted else "")
                    ),
                }
                hits = []
                log.info("Log Assistant tool call REDIRECTED (wrong tool for a period-count question): %s(%s)", fn["name"], arguments)
                messages.append({"role": "tool", "content": json.dumps(result)})
                continue

            if fn["name"] == "count_events" and comparison_periods and not periods_resolved:
                # Deterministic override: ignore whatever start/end the model
                # passed and fetch BOTH compared periods ourselves, pre-labeled
                # -- confirmed on net-flow this is necessary, not just
                # defensive (see _detect_comparison_periods' docstring for the
                # exact incident: the model's own call silently blended
                # yesterday+today together, then its final answer swapped
                # which number it called "today" vs. "yesterday" on top of
                # that -- both numbers were individually real, from actual
                # tool calls, so the grounding check alone didn't catch it).
                periods_resolved = True
                filter_args = await _sanitize_equality_filters(_filter_args_for_period_override(
                    query,
                    {k: v for k, v in arguments.items() if k not in ("start", "end")},
                ), query.question, ch_client)
                labeled_counts = []
                hostname_resolution_note = None
                for label, period_start, period_end in comparison_periods:
                    count, resolved_hostname, note = await _count_events_resolving_hostname(
                        ch_client,
                        hostname=filter_args.get("hostname"),
                        source_ip=filter_args.get("source_ip"),
                        vendor=filter_args.get("vendor"),
                        severity=filter_args.get("severity"),
                        program=filter_args.get("program"),
                        keyword=filter_args.get("keyword"),
                        only_anomalies=_parse_tool_bool(filter_args.get("only_anomalies")),
                        start=period_start,
                        end=period_end,
                    )
                    filter_args["hostname"] = resolved_hostname
                    hostname_resolution_note = hostname_resolution_note or note
                    labeled_counts.append({"period": label, "count": count})
                    grounded_counts.add(count)
                    data_tool_calls += 1
                    successful_tool_calls += 1
                known_identifiers |= {
                    v for v in (filter_args.get("hostname"), filter_args.get("source_ip")) if isinstance(v, str) and len(v) >= 3
                }
                # Answered directly, bypassing a further model round-trip --
                # see _period_override_plain_answer's docstring (the
                # identical lesson applied to the single-period override
                # below, and to _anomaly_summary_plain_answer for a
                # different tool entirely): handing this back to the model
                # as a "state this exactly" instruction leaves room for it
                # to invent a scope claim (e.g. a keyword) beyond what was
                # actually queried, which the count-claim grounding check
                # can't catch since it only verifies the NUMBER, not what
                # the number is claimed to represent.
                answer = _period_override_plain_answer(filter_args, labeled_counts, comparison_periods, hostname_resolution_note)
                # Logs the ACTUAL filter/windows used (filter_args + comparison_periods),
                # not just the model's raw, now-discarded `arguments` -- confirmed on
                # net-flow that logging only `arguments` here was actively misleading
                # during a later investigation: the real, deterministic start/end this
                # override used is invisible in that case, so a correct answer and
                # the model's own (irrelevant) date-math mistake were indistinguishable
                # from the log alone.
                log.info(
                    "Log Assistant tool call OVERRIDDEN (deterministic period comparison): "
                    "model_args=%s -> filter=%s periods=%s -> %s",
                    arguments, filter_args, comparison_periods, labeled_counts,
                )
                return AskResponse(answer=answer, sources=sources, model=settings.ollama_chat_model)

            if fn["name"] == "count_events" and single_period and not periods_resolved:
                # Same idea as the comparison override above, for a question
                # naming only ONE relative-time phrase ("what about
                # yesterday?") rather than two to compare. Confirmed on
                # net-flow this gap was real, not hypothetical: with no
                # deterministic path here, the model's own call for
                # "yesterday" produced a zero-width start==end window one
                # turn, then an inverted start-after-end window the very
                # next turn -- both silently returned count=0 regardless of
                # whether the device had any real activity. See
                # _detect_single_period's docstring for the full incident.
                periods_resolved = True
                label, period_start, period_end = single_period
                filter_args = await _sanitize_equality_filters(_filter_args_for_period_override(
                    query,
                    {k: v for k, v in arguments.items() if k not in ("start", "end")},
                ), query.question, ch_client)
                count, resolved_hostname, hostname_note = await _count_events_resolving_hostname(
                    ch_client,
                    hostname=filter_args.get("hostname"),
                    source_ip=filter_args.get("source_ip"),
                    vendor=filter_args.get("vendor"),
                    severity=filter_args.get("severity"),
                    program=filter_args.get("program"),
                    keyword=filter_args.get("keyword"),
                    only_anomalies=_parse_tool_bool(filter_args.get("only_anomalies")),
                    start=period_start,
                    end=period_end,
                )
                filter_args["hostname"] = resolved_hostname
                grounded_counts.add(count)
                data_tool_calls += 1
                successful_tool_calls += 1
                known_identifiers |= {
                    v for v in (filter_args.get("hostname"), filter_args.get("source_ip")) if isinstance(v, str) and len(v) >= 3
                }
                # Answered directly, bypassing a further model round-trip --
                # see _period_override_plain_answer's docstring for the
                # confirmed live incident this closes ("what about the
                # devices today" restated a real, hostname-only-scoped
                # count as if it were also keyword-scoped, which it never
                # was -- the same "state this exactly" instruction left
                # room to invent a scope claim the count-claim grounding
                # check can't catch, since it only verifies the number).
                labeled_counts = [{"period": label, "count": count}]
                answer = _period_override_plain_answer(filter_args, labeled_counts, None, hostname_note)
                # See the comparison override above for why this logs the actual
                # filter_args/period_start/period_end used, not just the model's
                # raw (discarded) `arguments`.
                log.info(
                    "Log Assistant tool call OVERRIDDEN (deterministic single period): "
                    "model_args=%s -> filter=%s period=%s(%s to %s) -> %s",
                    arguments, filter_args, label, period_start, period_end, labeled_counts,
                )
                return AskResponse(answer=answer, sources=sources, model=settings.ollama_chat_model)

            # A "count_events called again after periods_resolved" refusal
            # branch used to live here. It's gone, not just moved: all
            # three places that set periods_resolved = True (above, and the
            # comparison/single-period overrides below) now `return` the
            # final answer directly instead of `continue`-ing the loop (see
            # _period_override_plain_answer) -- so a retry within the SAME
            # ask() call can no longer happen at all, and the refusal branch
            # had become unreachable dead code once that change landed.

            if fn["name"] == "anomaly_summary" and anomaly_summary_executed_this_turn:
                result = {
                    "error": (
                        "Already answered -- use the anomaly_summary result already given above. "
                        "Do not call anomaly_summary again for this question."
                    ),
                }
                hits = []
                log.info("Log Assistant tool call REFUSED (anomaly_summary already executed this turn): %s(%s)", fn["name"], arguments)
                messages.append({"role": "tool", "content": json.dumps(result)})
                continue

            result, hits = await _execute_tool(fn["name"], arguments, os_client, ch_client, db, query.question)
            # Temporary diagnostic: the only way to see what the model actually
            # asked for and what came back, since the old plain access-log line
            # (POST /api/log-assistant/ask 200) hides both -- a 200 here says
            # nothing about whether the tool call itself found real data.
            log.info("Log Assistant tool call: %s(%s) -> %s", fn["name"], arguments, _truncate(json.dumps(result), 1000))
            data_tool_calls += 1
            if "error" not in result:
                successful_tool_calls += 1
            if fn["name"] == "anomaly_summary":
                anomaly_summary_executed_this_turn = True
                if result.get("reason") == "interface_flapping":
                    interface_flapping_caveat_needed = True
            grounded_counts |= _grounded_counts_from_result(fn["name"], result)
            # From the result (hostnames/IPs the tool found) AND from the call's
            # own arguments -- count_events/search_logs never echo the hostname
            # filter back in their result, only in what was asked for, so the
            # result alone misses the exact case that originally motivated this
            # (a hostname filter argument, not a result field, polluting the
            # digit extraction below).
            known_identifiers |= _identifiers_from_result(fn["name"], result)
            if fn["name"] == "list_devices":
                list_devices_results_this_turn |= {
                    d.get("hostname") for d in result.get("devices_sorted_busiest_first", [])
                    if isinstance(d.get("hostname"), str)
                }
            known_identifiers |= {
                v for v in (arguments.get("hostname"), arguments.get("source_ip")) if isinstance(v, str) and len(v) >= 3
            }
            sources.extend(hits)
            messages.append({"role": "tool", "content": json.dumps(result)})
            if (
                fn["name"] == "semantic_search" and hits
                and query.source_ip and query.start and query.end
                and not _wants_ranking(query.question) and not _wants_count(query.question)
                and not _wants_log_rows(query.question) and not _wants_incidents(query.question)
                and not _wants_breakdown(query.question) and not _wants_other_devices(query.question)
            ):
                # Confirmed live, twice, as a real pattern worth closing
                # deterministically rather than just patching each
                # individual offender: an open-ended "explain this anomaly"
                # question (source_ip + a narrow window from the UI's
                # "Explain this anomaly" link -- none of the other four
                # established question shapes) already got a real,
                # correctly window-scoped semantic_search result back --
                # then the model made a FURTHER tool call anyway (first
                # anomaly_summary with invented, ignored arguments and a
                # misleading all-time result -- see the dedicated bypass
                # guard above; then, separately, a correctly-scoped but
                # needlessly terse aggregate_events call, "the program with
                # the most events is wireless,debug with 192 events"
                # instead of ever describing what's actually in the real
                # retrieved log lines) and answered from THAT instead.
                # Nothing about this question shape ever needs a second
                # tool call: semantic_search already found what the
                # question asked for. Stopping here and building the
                # answer directly from these hits removes the model's
                # chance to wander into a further call, whatever shape its
                # own next guess takes, exactly the same "don't trust the
                # model's downstream judgment once real grounding data is
                # already in hand" rationale as every other deterministic
                # bypass in this file.
                answer = _semantic_search_hits_plain_answer(hits) or (
                    "Real anomaly data was found for this window, but a clear summary couldn't be "
                    "generated -- see the cited log lines below."
                )
                return AskResponse(answer=answer, sources=sources, model=settings.ollama_chat_model)
            if fn["name"] == "anomaly_summary" and "error" not in result:
                # Same reasoning as the tool-less force-resolve path above
                # (see _anomaly_summary_plain_answer's docstring): the model
                # called the right tool itself here, so the real answer is
                # already known with certainty -- asking it for one more
                # round-trip to phrase it in English is pure latency risk on
                # this CPU-only model, confirmed repeatedly to sometimes cost
                # minutes and push the request past the UI's timeout, for a
                # step that adds no information.
                #
                # No longer gated on forced_anomaly_reason -- confirmed live
                # as a real, reproduced bug once it was: "ethernet flapping"
                # (not forced -- it's neither a ranking question nor a
                # bare follow-up inheriting one, so forced_anomaly_reason
                # was None) still had the model call anomaly_summary
                # correctly ON ITS OWN, get back the real, correct
                # breakdown -- and the model's EVENTUAL final answer was
                # "It seems you've already received the answer through a
                # previous call to anomaly_summary... feel free to ask!",
                # essentially paraphrasing the SEPARATE "already answered"
                # refusal message (from a second, redundant call the model
                # also made) instead of ever restating the real data from
                # its first, successful call. The exact "prompting alone
                # isn't reliable" lesson this bypass exists for applies
                # identically whether the right tool call was forced or
                # the model's own correct choice -- there's no reason to
                # trust the model's restatement in one case and not the
                # other once the real data is already in hand either way.
                #
                # EXCEPT when real hits from an earlier tool call THIS turn
                # are already in `sources` and this isn't actually a
                # ranking question -- confirmed live as a real, reproduced
                # bug: an open-ended "explain this anomaly" question
                # (source_ip + a narrow window from the UI, no "most"/
                # "top"/"which device" language at all) got a real,
                # correctly window-scoped semantic_search result back
                # first, then the model ALSO called anomaly_summary with
                # reason=<...> plus invented, non-schema hostname/start
                # arguments (this tool's own declared schema -- see
                # TOOL_DEFINITIONS above -- has no hostname/start/end
                # parameters at all; it is unconditionally cumulative/
                # all-time by design, exactly as its own description and
                # result "note" field both already say). This bypass fired
                # unconditionally on success anyway, discarding the real,
                # correct, window-scoped hits already in hand and answering
                # instead with an irrelevant all-time, whole-network device
                # ranking that happened to coincidentally put the same
                # device on top ("PTP_Ksara_to_Chams_Anjar, with 53398
                # events (cumulative, all-time)...") for a question about
                # one specific 25-minute window. When this fires, answer
                # from the real hits already in hand instead -- never from
                # an all-time aggregate the question never asked for.
                if sources and not forced_anomaly_reason and not _wants_ranking(query.question):
                    answer = _semantic_search_hits_plain_answer(sources) or (
                        "Real anomaly data was found for this window, but a clear summary couldn't be "
                        "generated -- see the cited log lines below."
                    )
                    return AskResponse(answer=answer, sources=sources, model=settings.ollama_chat_model)
                answer = _anomaly_summary_plain_answer(result)
                if result.get("reason") == "interface_flapping":
                    answer += f"\n\n({_INTERFACE_FLAPPING_CAVEAT})"
                if single_period or comparison_periods:
                    answer += f"\n\n({_ANOMALY_SUMMARY_ALL_TIME_CAVEAT})"
                return AskResponse(answer=answer, sources=sources, model=settings.ollama_chat_model)

    # Exhausted MAX_TOOL_ITERATIONS without a plain-text final answer --
    # say so rather than silently dropping the question or looping forever
    # (a real risk with a small model: see _AGENT_INSTRUCTIONS' explicit
    # "do not call the same tool twice" for the failure mode this guards).
    return AskResponse(
        answer=(
            "The assistant made several tool calls but didn't settle on a final answer in time -- "
            "try a narrower or more specific question."
        ),
        sources=sources, model=settings.ollama_chat_model,
    )
