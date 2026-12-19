"""CSAF sources (System -> Data, admins only, reads included: the list says what the
backend fetches) and the vendor statements about one vulnerability (public read)."""
from fastapi import APIRouter, Depends, HTTPException, status

from app.core.config import settings
from app.repositories.csaf_repository import CsafSourceNameTaken
from app.schemas.csaf import (
    CsafPreset,
    CsafPullResponse,
    CsafSourceListResponse,
    CsafSourceRequest,
    CsafSourceResponse,
    CsafSourceUpdateRequest,
    CsafVulnerabilityResponse,
)
from app.services.audit_service import AuditService, get_audit_service
from app.services.csaf_service import PRESETS, CsafService, CsafSourceNotFound, get_csaf_service
from app.services.ingestion.csaf_client import CsafError
from app.utils.strings import mask_url_credentials

router = APIRouter()
statements_router = APIRouter()


def _audit(source: CsafSourceResponse) -> dict:
    return {"name": source.name, "url": mask_url_credentials(source.url), "enabled": source.enabled, "allowGreen": source.allow_green}


@router.get("", response_model=CsafSourceListResponse)
async def list_csaf_sources(service: CsafService = Depends(get_csaf_service)) -> CsafSourceListResponse:
    return CsafSourceListResponse(items=await service.list_sources(), enabled=settings.csaf_enabled,
                                  initialDays=settings.csaf_initial_days)


@router.get("/presets", response_model=list[CsafPreset])
async def list_csaf_presets() -> list[CsafPreset]:
    return list(PRESETS)


@router.post("", response_model=CsafSourceResponse, status_code=status.HTTP_201_CREATED)
async def create_csaf_source(
    payload: CsafSourceRequest,
    service: CsafService = Depends(get_csaf_service),
    audit_service: AuditService = Depends(get_audit_service),
) -> CsafSourceResponse:
    try:
        created = await service.create_source(payload)
    except CsafSourceNameTaken as exc:
        raise HTTPException(status_code=409, detail="A CSAF source of this name exists.") from exc
    except CsafError as exc:
        raise HTTPException(status_code=400, detail=exc.message) from exc
    await audit_service.record_event("csaf_source_added", metadata={"label": "CSAF source added", "sourceName": created.name},
                                     result=_audit(created))
    return created


@router.put("/{source_id}", response_model=CsafSourceResponse)
async def update_csaf_source(
    source_id: str,
    payload: CsafSourceUpdateRequest,
    service: CsafService = Depends(get_csaf_service),
    audit_service: AuditService = Depends(get_audit_service),
) -> CsafSourceResponse:
    try:
        updated = await service.update_source(source_id, payload)
    except CsafSourceNotFound as exc:
        raise HTTPException(status_code=404, detail="CSAF source not found") from exc
    except CsafSourceNameTaken as exc:
        raise HTTPException(status_code=409, detail="A CSAF source of this name exists.") from exc
    except CsafError as exc:
        raise HTTPException(status_code=400, detail=exc.message) from exc
    await audit_service.record_event("csaf_source_updated",
                                     metadata={"label": "CSAF source updated", "sourceName": updated.name},
                                     result=_audit(updated))
    return updated


@router.delete("/{source_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_csaf_source(
    source_id: str,
    service: CsafService = Depends(get_csaf_service),
    audit_service: AuditService = Depends(get_audit_service),
) -> None:
    try:
        source = await service.get_source(source_id)
    except CsafSourceNotFound as exc:
        raise HTTPException(status_code=404, detail="CSAF source not found") from exc
    await service.delete_source(source_id)
    await audit_service.record_event("csaf_source_removed",
                                     metadata={"label": "CSAF source removed", "sourceName": source.name},
                                     result=_audit(source))


@router.post("/{source_id}/pull", response_model=CsafPullResponse)
async def pull_csaf_source(
    source_id: str,
    service: CsafService = Depends(get_csaf_service),
    audit_service: AuditService = Depends(get_audit_service),
) -> CsafPullResponse:
    """Read the source now: new and changed documents since its last read."""
    try:
        result, error = await service.pull(source_id)
        source = await service.get_source(source_id)
    except CsafSourceNotFound as exc:
        raise HTTPException(status_code=404, detail="CSAF source not found") from exc
    await audit_service.record_event(
        "csaf_source_pulled",
        status="failed" if error else "completed",
        metadata={"label": "CSAF source read", "sourceName": source.name},
        result=result.model_dump(by_alias=True) if result else None,
        error=error.message if error else None,
    )
    return CsafPullResponse(ok=error is None, errorKind=error.kind if error else None,
                            error=error.message if error else None, result=result, source=source)


@statements_router.get("/{vuln_id}", response_model=CsafVulnerabilityResponse)
async def csaf_statements(vuln_id: str, service: CsafService = Depends(get_csaf_service)) -> CsafVulnerabilityResponse:
    """What vendors' CSAF advisories say about one CVE, and which inventory items they name."""
    from app.services.inventory_service import get_inventory_service

    inventory = await (await get_inventory_service()).list_all_cached()
    return await service.statements_for_vulnerability([vuln_id.strip().upper()], inventory)
