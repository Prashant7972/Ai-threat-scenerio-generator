"""AIID (AI Incident Database) API collector with local snapshot caching and offline fallback."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_AIID_CACHE_PATH = WORKSPACE_ROOT / "data" / "sources" / "aiid_incidents.json"
DEFAULT_AIID_GRAPHQL_URL = "https://incidentdatabase.ai/api/graphql"

INCIDENT_QUERY = """
query FetchIncident($id: Int!) {
  incident(filter: {incident_id: {EQ: $id}}) {
    incident_id
    title
    description
    date
    reports {
      report_number
      title
      url
    }
  }
}
""".strip()

SEARCH_INCIDENTS_QUERY = """
query ListIncidents($limit: Int!, $offset: Int!) {
  incidents(pagination: {limit: $limit, offset: $offset}) {
    incident_id
    title
    description
    date
  }
}
""".strip()


def normalize_aiid_id(incident_id: int | str) -> tuple[str, int]:
    """Normalize '352' or 'AIID-INC-0352' into ('AIID-INC-0352', 352)."""
    if isinstance(incident_id, int):
        if incident_id <= 0:
            raise ValueError(f"AIID incident ID must be positive: {incident_id}")
        num = incident_id
    else:
        raw = str(incident_id).strip()
        match = re.search(r"(\d+)$", raw)
        if not match:
            raise ValueError(f"Invalid AIID incident identifier '{incident_id}'")
        num = int(match.group(1))
    return f"AIID-INC-{num:04d}", num


class AIIDIncidentRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    incident_id: str
    numeric_id: int = 0
    source_url: str
    incident_title: str = Field(min_length=1)
    description: str = ""
    incident_date: str = ""
    retrieval_date: str = Field(default_factory=lambda: datetime.now(UTC).date().isoformat())
    mapping_rationale: str = ""
    mapped_specs: list[str] = Field(default_factory=list)
    verification_status: str = "verified_incident"
    eligible_for_release_quota: bool = True
    source_api: str = "aiid_graphql"
    reports: list[dict[str, Any]] = Field(default_factory=list)

    @field_validator("incident_id")
    @classmethod
    def check_incident_id(cls, v: str) -> str:
        norm, _ = normalize_aiid_id(v)
        return norm

    def model_post_init(self, __context: Any) -> None:
        if self.numeric_id <= 0:
            _, num = normalize_aiid_id(self.incident_id)
            self.numeric_id = num


class AIIDClient:
    """Official AIID GraphQL API client with strict TLS and local caching support."""

    def __init__(
        self,
        endpoint: str = DEFAULT_AIID_GRAPHQL_URL,
        timeout: float = 20.0,
        transport: httpx.BaseTransport | None = None,
    ):
        if not endpoint.startswith("https://"):
            raise ValueError(f"AIID GraphQL endpoint must use HTTPS: {endpoint}")
        self.endpoint = endpoint
        self.timeout = timeout
        self.transport = transport

    def _post_graphql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        client_kwargs: dict[str, Any] = {
            "verify": True,
            "follow_redirects": False,
            "trust_env": False,
            "timeout": self.timeout,
        }
        if self.transport is not None:
            client_kwargs["transport"] = self.transport
        with httpx.Client(**client_kwargs) as client:
            resp = client.post(
                self.endpoint,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                json={"query": query, "variables": variables},
            )
            resp.raise_for_status()
            payload = resp.json()
        if not isinstance(payload, dict):
            raise ValueError("AIID API returned non-JSON object response")
        if payload.get("errors"):
            raise ValueError(f"AIID GraphQL error: {payload['errors']}")
        return payload.get("data") or {}

    def fetch_incident(self, incident_id: int | str) -> AIIDIncidentRecord:
        norm_id, num_id = normalize_aiid_id(incident_id)
        data = self._post_graphql(INCIDENT_QUERY, {"id": num_id})
        item = data.get("incident")
        if not item:
            raise ValueError(f"AIID incident {num_id} not found via API")
        title = item.get("title") or f"AIID Incident {num_id}"
        return AIIDIncidentRecord(
            incident_id=norm_id,
            numeric_id=num_id,
            source_url=f"https://incidentdatabase.ai/cite/{num_id}/",
            incident_title=str(title),
            description=str(item.get("description") or ""),
            incident_date=str(item.get("date") or ""),
            retrieval_date=datetime.now(UTC).date().isoformat(),
            verification_status="verified_incident",
            eligible_for_release_quota=True,
            source_api="aiid_graphql",
            reports=list(item.get("reports") or []),
        )

    def search_incidents(self, limit: int = 20, offset: int = 0) -> list[AIIDIncidentRecord]:
        if limit <= 0 or limit > 100:
            raise ValueError("limit must be between 1 and 100")
        data = self._post_graphql(SEARCH_INCIDENTS_QUERY, {"limit": limit, "offset": offset})
        rows = data.get("incidents") or []
        records: list[AIIDIncidentRecord] = []
        today = datetime.now(UTC).date().isoformat()
        for row in rows:
            num_id = int(row["incident_id"])
            norm_id, _ = normalize_aiid_id(num_id)
            records.append(
                AIIDIncidentRecord(
                    incident_id=norm_id,
                    numeric_id=num_id,
                    source_url=f"https://incidentdatabase.ai/cite/{num_id}/",
                    incident_title=str(row.get("title") or f"AIID Incident {num_id}"),
                    description=str(row.get("description") or ""),
                    incident_date=str(row.get("date") or ""),
                    retrieval_date=today,
                    source_api="aiid_graphql",
                )
            )
        return records

    def fetch_or_fallback(
        self,
        incident_ids: list[int | str],
        cache_path: Path = DEFAULT_AIID_CACHE_PATH,
        allow_cache_fallback: bool = True,
    ) -> list[AIIDIncidentRecord]:
        cached_by_id = {rec.incident_id: rec for rec in load_cached_aiid_incidents(cache_path)} if cache_path.exists() else {}
        results: list[AIIDIncidentRecord] = []
        for raw_id in incident_ids:
            norm_id, _ = normalize_aiid_id(raw_id)
            try:
                live_rec = self.fetch_incident(norm_id)
                if norm_id in cached_by_id:
                    existing = cached_by_id[norm_id]
                    live_rec.mapping_rationale = existing.mapping_rationale
                    live_rec.mapped_specs = list(existing.mapped_specs)
                results.append(live_rec)
            except Exception as exc:
                if allow_cache_fallback and norm_id in cached_by_id:
                    fallback = cached_by_id[norm_id].model_copy(update={"source_api": "local_cache"})
                    results.append(fallback)
                else:
                    raise ValueError(f"Failed to fetch {norm_id} from AIID API and no cache entry available: {exc}") from exc
        return results


def load_cached_aiid_incidents(cache_path: Path = DEFAULT_AIID_CACHE_PATH) -> list[AIIDIncidentRecord]:
    if not cache_path.exists():
        return []
    raw = json.loads(cache_path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError(f"AIID cache at {cache_path} must be a JSON array")
    records: list[AIIDIncidentRecord] = []
    for item in raw:
        data = dict(item)
        data.setdefault("source_api", "local_cache")
        records.append(AIIDIncidentRecord.model_validate(data))
    return records


def save_aiid_incidents_cache(incidents: list[AIIDIncidentRecord], cache_path: Path) -> Path:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = [inc.model_dump(mode="json") for inc in incidents]
    cache_path.write_text(json.dumps(serialized, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return cache_path
