"""Collectors and normalizers for MITRE ATLAS, AIID API, and case-study attack attributes."""

from .aiid_collector import (
    AIIDClient,
    AIIDIncidentRecord,
    load_cached_aiid_incidents,
    save_aiid_incidents_cache,
)
from .atlas_collector import (
    AtlasCaseStudy,
    AtlasCatalog,
    AtlasMitigation,
    AtlasTactic,
    AtlasTechnique,
    build_atlas_mappers,
    classify_with_atlas,
    fetch_atlas_catalog,
    load_atlas_catalog,
)
from .normalizer import (
    AttackAttributeRecord,
    load_attack_attribute_record,
    load_scenario_contract,
    normalize_attack_attributes_to_pattern,
)

__all__ = [
    "AIIDClient",
    "AIIDIncidentRecord",
    "AtlasCaseStudy",
    "AtlasCatalog",
    "AtlasMitigation",
    "AtlasTactic",
    "AtlasTechnique",
    "AttackAttributeRecord",
    "build_atlas_mappers",
    "classify_with_atlas",
    "fetch_atlas_catalog",
    "load_attack_attribute_record",
    "load_atlas_catalog",
    "load_cached_aiid_incidents",
    "load_scenario_contract",
    "normalize_attack_attributes_to_pattern",
    "save_aiid_incidents_cache",
]
