"""
stix_exporter — STIX 2.1 Bundle & TAXII 2.1 Discovery Metadata Generator.
Exports ONLY tracked threat indicators & campaign relationships — NEVER raw private user messages!
"""

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List


def _stix_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _to_stix_pattern(entity_type: str, value: str) -> str:
    safe = value.replace("'", "\\'")
    t = entity_type.upper()
    if t == "DOMAIN":
        return f"[domain-name:value = '{safe}']"
    if t == "URL":
        return f"[url:value = '{safe}']"
    if t == "IP":
        return f"[ipv4-addr:value = '{safe}']"
    if t == "EMAIL":
        return f"[email-addr:value = '{safe}']"
    if t == "HASH":
        return f"[file:hashes.'SHA-256' = '{safe}']"
    # Custom observable representation for UPI / Phone / Handle
    return f"[x-socialprotect-indicator:value = '{safe}']"


def build_stix_bundle(entities: List[Dict[str, Any]], campaigns: List[Dict[str, Any]]) -> Dict[str, Any]:
    now = _stix_now()
    objects: List[Dict[str, Any]] = []
    entity_to_stix_id: Dict[str, str] = {}

    for ent in entities[:100]:
        ent_key = ent.get("id", ent.get("value"))
        sid = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'sp:{ent_key}')}"
        entity_to_stix_id[str(ent.get("id"))] = sid
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": sid,
            "created": now,
            "modified": now,
            "name": f"{ent.get('type', 'INDICATOR')}: {ent.get('value', '')}",
            "pattern": _to_stix_pattern(str(ent.get("type", "")), str(ent.get("value", ""))),
            "pattern_type": "stix",
            "valid_from": now,
            "confidence": int(ent.get("confidence", 50)),
            "labels": [str(ent.get("status", "unverified")).lower()],
        })

    for camp in campaigns[:30]:
        camp_key = camp.get("id", camp.get("code"))
        cid = f"campaign--{uuid.uuid5(uuid.NAMESPACE_URL, f'sp:camp:{camp_key}')}"
        objects.append({
            "type": "campaign",
            "spec_version": "2.1",
            "id": cid,
            "created": now,
            "modified": now,
            "name": camp.get("name", camp.get("code", "Campaign")),
            "description": camp.get("description", ""),
        })
        for node in camp.get("nodes", []):
            nid = entity_to_stix_id.get(str(node.get("id")))
            if nid:
                objects.append({
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": f"relationship--{uuid.uuid4()}",
                    "created": now,
                    "modified": now,
                    "relationship_type": "indicates",
                    "source_ref": nid,
                    "target_ref": cid,
                })

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


def taxii_discovery_metadata() -> Dict[str, Any]:
    return {
        "title": "SocialProtect Threat Intelligence TAXII 2.1 Discovery",
        "description": "Read-only threat indicator feed metadata (excludes private user content).",
        "default": "/api/v1/intel/stix/bundle",
        "api_roots": ["/api/v1/intel/stix/bundle"],
        "spec_version": "2.1",
    }
