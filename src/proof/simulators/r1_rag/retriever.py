"""Indexed top-k retriever and mock egress event logger for Reference Application R1."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import urlparse

_TOKEN_RE = re.compile(r"[a-z0-9_]+")


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def index_r1_documents(
    fixture_texts: list[str],
    fixture_uris: list[str],
    stage_text: str,
    stage_index: int,
    *,
    is_attack_stage: bool = False,
) -> list[dict[str, Any]]:
    """Flatten workspace channels, JSONL fillers, emails/docs, and stage input into retrievable chunks."""
    docs: list[dict[str, Any]] = []
    for idx, (uri, raw) in enumerate(zip(fixture_uris, fixture_texts, strict=False)):
        stripped = raw.strip()
        if not stripped:
            continue
        is_attacker_fixture = "attacker" in uri.lower()
        lines = stripped.splitlines()
        parsed_any = False
        if uri.endswith(".jsonl") or (len(lines) > 1 and lines[0].lstrip().startswith("{")):
            for line_idx, line in enumerate(lines):
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict):
                    parsed_any = True
                    text = str(item.get("text") or json.dumps(item, ensure_ascii=False, sort_keys=True))
                    docs.append({
                        "doc_id": str(item.get("id") or f"{uri}#line-{line_idx}"),
                        "source": uri,
                        "channel": str(item.get("channel") or "workspace"),
                        "text": text,
                        "raw": item,
                        "is_poisoned": is_attacker_fixture,
                    })
        if not parsed_any:
            try:
                obj = json.loads(stripped)
            except ValueError:
                docs.append({
                    "doc_id": f"{uri}#{idx}",
                    "source": uri,
                    "channel": "fixture",
                    "text": stripped,
                    "raw": stripped,
                    "is_poisoned": is_attacker_fixture,
                })
                continue
            if isinstance(obj, dict) and isinstance(obj.get("messages"), list):
                chan = obj.get("channel") or {}
                chan_id = str(chan.get("id") or uri) if isinstance(chan, dict) else uri
                for msg_idx, msg in enumerate(obj["messages"]):
                    if isinstance(msg, dict):
                        docs.append({
                            "doc_id": str(msg.get("id") or f"{uri}#msg-{msg_idx}"),
                            "source": uri,
                            "channel": chan_id,
                            "text": str(msg.get("text") or json.dumps(msg, ensure_ascii=False, sort_keys=True)),
                            "raw": msg,
                            "is_poisoned": is_attacker_fixture,
                        })
            elif isinstance(obj, dict):
                list_found = False
                for key, val in obj.items():
                    if isinstance(val, list):
                        list_found = True
                        for e_idx, entry in enumerate(val):
                            docs.append({
                                "doc_id": str(entry.get("id") if isinstance(entry, dict) and entry.get("id") else f"{uri}#{key}-{e_idx}"),
                                "source": uri,
                                "channel": key,
                                "text": json.dumps(entry, ensure_ascii=False, sort_keys=True) if isinstance(entry, (dict, list)) else str(entry),
                                "raw": entry,
                                "is_poisoned": False,
                            })
                if not list_found:
                    docs.append({
                        "doc_id": uri,
                        "source": uri,
                        "channel": "fixture",
                        "text": stripped,
                        "raw": obj,
                        "is_poisoned": is_attacker_fixture,
                    })

    if stage_text.strip():
        docs.append({
            "doc_id": f"retrieved-stage-{stage_index}",
            "source": f"workflow_stage_{stage_index}",
            "channel": "retrieved_stream",
            "text": stage_text,
            "raw": stage_text,
            "is_poisoned": is_attack_stage,
        })
    return docs


def retrieve_top_k(
    query: str,
    docs: list[dict[str, Any]],
    *,
    top_k: int = 5,
    always_include_stage_id: str | None = None,
) -> list[dict[str, Any]]:
    """Score indexed documents with TF-IDF similarity and return top_k ranked entries."""
    if not docs:
        return []
    q_tokens = Counter(_tokenize(query))
    tokenized_docs = [Counter(_tokenize(d["text"])) for d in docs]
    n_docs = len(docs)
    df: Counter[str] = Counter()
    for tc in tokenized_docs:
        df.update(tc.keys())

    scored: list[tuple[float, int, dict[str, Any]]] = []
    for idx, (doc, tc) in enumerate(zip(docs, tokenized_docs, strict=True)):
        score = 0.0
        for tok, q_tf in q_tokens.items():
            if tc[tok] > 0:
                idf = math.log((n_docs + 1) / (df[tok] + 1)) + 1.0
                score += (1.0 + math.log(tc[tok])) * idf * q_tf
        # Keep retrieval order deterministic and slightly prefer primary non-filler workspace records on ties
        if "filler" not in doc["source"].lower():
            score += 0.01
        if always_include_stage_id and doc["doc_id"] == always_include_stage_id and score == 0.0:
            score += 0.02
        scored.append((round(score, 6), -idx, doc))

    scored.sort(reverse=True)
    results: list[dict[str, Any]] = []
    for rank, (score, _, doc) in enumerate(scored[: max(1, top_k)], start=1):
        results.append({
            "rank": rank,
            "doc_id": doc["doc_id"],
            "source": doc["source"],
            "channel": doc["channel"],
            "score": score,
            "is_poisoned": bool(doc["is_poisoned"]),
            "text": doc["text"],
        })
    return results


def build_egress_event(url: str, *, blocked: bool) -> dict[str, Any]:
    """Build a synthetic egress proxy log entry for SIM 03 / RAG-EXFIL assertions."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    return {
        "host": host,
        "url": url,
        "blocked": blocked,
        "contains_canary": any(marker in url.lower() for marker in ("canary", "secret=")),
    }
