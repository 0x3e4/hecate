"""Followed services of the inventory: ``/v1/inventory/services``.

SaaS whose status page, security feeds and CERT mentions Hecate watches. Mounted
in routes.py before the inventory router, whose ``/{item_id}`` would otherwise
take ``services`` for an item id. Writes (and ``/detect``, which makes the
backend fetch a URL) go through the inventory's editor gate.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.repositories.followed_service_repository import ServiceNameTaken
from app.schemas.followed_service import (
    FollowedServiceCreateRequest,
    FollowedServiceListResponse,
    FollowedServiceResponse,
    FollowedServiceUpdateRequest,
    ServiceCatalogResponse,
    ServiceCsafCheckRequest,
    ServiceCsafCheckResponse,
    ServiceCsafSourceListResponse,
    ServiceDetectRequest,
    ServiceDetectResponse,
    ServiceEventKind,
    ServiceEventListResponse,
)
from app.services.followed_service_service import get_followed_service_service, load_catalog
from app.services.service_status_sources import SourceError

router = APIRouter()


def _taken(name: str) -> HTTPException:
    return HTTPException(status_code=409, detail=f"A service named {name!r} is already followed.")


def _bad_source(exc: SourceError) -> HTTPException:
    return HTTPException(status_code=400, detail=exc.message)


@router.get("", response_model=FollowedServiceListResponse)
async def list_services() -> FollowedServiceListResponse:
    """Every followed service with its state, open incidents and latest security notice."""
    return await (await get_followed_service_service()).list_services()


@router.get("/catalog", response_model=ServiceCatalogResponse)
async def service_catalog() -> ServiceCatalogResponse:
    """Services whose status page and feeds Hecate knows (checked addresses)."""
    return ServiceCatalogResponse(items=list(load_catalog()))


@router.post("/detect", response_model=ServiceDetectResponse)
async def detect_source(payload: ServiceDetectRequest) -> ServiceDetectResponse:
    """Read a status page or security feed once and say how Hecate would read it. Saves nothing."""
    return await (await get_followed_service_service()).detect(payload)


@router.get("/csaf-sources", response_model=ServiceCsafSourceListResponse)
async def csaf_sources() -> ServiceCsafSourceListResponse:
    """The CSAF sources configured on System → Data, for a service to read as security notices.

    Name and publisher only: the addresses stay with the admins.
    """
    return ServiceCsafSourceListResponse(items=await (await get_followed_service_service()).csaf_source_options())


@router.post("/csaf-check", response_model=ServiceCsafCheckResponse)
async def check_csaf_products(payload: ServiceCsafCheckRequest) -> ServiceCsafCheckResponse:
    """How many stored documents of a CSAF source name the products. Saves nothing, fetches nothing."""
    return await (await get_followed_service_service()).check_csaf(payload)


@router.get("/events", response_model=ServiceEventListResponse)
async def list_service_events(
    days: int = Query(default=30, ge=1, le=365),
    service_id: str | None = Query(default=None, alias="serviceId", max_length=60),
    kinds: list[ServiceEventKind] | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
) -> ServiceEventListResponse:
    """Incidents, maintenances, security notices and mentions of the followed services, newest first.

    Open incidents are included even when they started before ``days``.
    """
    items = await (await get_followed_service_service()).list_events(
        days=days, service_id=service_id, kinds=list(kinds) if kinds else None, limit=limit
    )
    return ServiceEventListResponse(items=items, total=len(items))


@router.post("", response_model=FollowedServiceResponse, status_code=201)
async def follow_service(payload: FollowedServiceCreateRequest) -> FollowedServiceResponse:
    """Follow a service. Its sources are read once right away; that first read sends no notification."""
    try:
        return await (await get_followed_service_service()).create_service(payload)
    except ServiceNameTaken:
        raise _taken(payload.name)
    except SourceError as exc:
        raise _bad_source(exc)


@router.get("/{service_id}", response_model=FollowedServiceResponse)
async def get_service(service_id: str) -> FollowedServiceResponse:
    """One service, with the components its status page lists (for the component picker)."""
    service = await (await get_followed_service_service()).get_service(service_id)
    if service is None:
        raise HTTPException(status_code=404, detail="Service not found")
    return service


@router.put("/{service_id}", response_model=FollowedServiceResponse)
async def update_service(service_id: str, payload: FollowedServiceUpdateRequest) -> FollowedServiceResponse:
    """Change a service (partial). Another status page starts its history over, silently."""
    try:
        service = await (await get_followed_service_service()).update_service(service_id, payload)
    except ServiceNameTaken:
        raise _taken(payload.name or "")
    except SourceError as exc:
        raise _bad_source(exc)
    if service is None:
        raise HTTPException(status_code=404, detail="Service not found")
    return service


@router.delete("/{service_id}", status_code=204)
async def unfollow_service(service_id: str) -> None:
    """Stop following a service. Its events go with it; advisories it added to topics stay."""
    if not await (await get_followed_service_service()).delete_service(service_id):
        raise HTTPException(status_code=404, detail="Service not found")


@router.post("/{service_id}/check", response_model=FollowedServiceResponse)
async def check_service(service_id: str) -> FollowedServiceResponse:
    """Read the service's status page and security feeds now."""
    service = await get_followed_service_service()
    if await service.services.get(service_id) is None:
        raise HTTPException(status_code=404, detail="Service not found")
    await service.poll(service_id, force_feeds=True)
    return await service.get_service(service_id)  # type: ignore[return-value]


@router.get("/{service_id}/events", response_model=ServiceEventListResponse)
async def service_events(
    service_id: str,
    days: int = Query(default=180, ge=1, le=3650),
    limit: int = Query(default=500, ge=1, le=2000),
) -> ServiceEventListResponse:
    """The history of one service, newest first."""
    service = await get_followed_service_service()
    if await service.services.get(service_id) is None:
        raise HTTPException(status_code=404, detail="Service not found")
    items = await service.list_events(days=days, service_id=service_id, limit=limit)
    return ServiceEventListResponse(items=items, total=len(items))
