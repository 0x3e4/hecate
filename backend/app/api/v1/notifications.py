from urllib.parse import urlsplit

from fastapi import APIRouter, Body, Depends, HTTPException

from app.schemas.notification import (
    NotificationChannelAddRequest,
    NotificationChannelListResponse,
    NotificationChannelResponse,
    NotificationRuleCreate,
    NotificationRuleListResponse,
    NotificationRuleResponse,
    NotificationStatusResponse,
    NotificationTemplateCreate,
    NotificationTemplateListResponse,
    NotificationTemplateResponse,
    NotificationTestResponse,
)
from app.services.notification_service import NotificationService, get_notification_service
from app.services.service_events import SERVICE_RULE_EVENTS
from app.services.system_notifications import SYSTEM_EVENTS

router = APIRouter()


def _redact_channel_url(url: str) -> str:
    """Mask the secret-bearing part of an Apprise channel URL.

    Apprise URLs embed live third-party credentials (Slack/Discord webhook
    tokens, SMTP passwords, bot tokens) in the userinfo, host, and/or path, so
    the full value must never be returned on the read API — which is
    unauthenticated by design (the ``require_admin_write`` router gate only
    covers mutating methods, so ``GET /notifications/channels`` is public).
    Only the scheme (service type) is preserved so an operator can still
    identify the channel; everything that could carry a secret is masked.
    """
    if not url:
        return ""
    scheme = urlsplit(url).scheme
    return f"{scheme}://***" if scheme else "***"


# --- Health / Test ---


@router.get("/status", response_model=NotificationStatusResponse)
async def notification_status(
    service: NotificationService = Depends(get_notification_service),
) -> NotificationStatusResponse:
    info = await service.health()
    return NotificationStatusResponse(
        enabled=bool(info.get("enabled", False)),
        reachable=bool(info.get("reachable", False)),
        url="",
        tags=None,
    )


@router.post("/test", response_model=NotificationTestResponse)
async def send_test_notification(
    tag: str | None = Body(default=None, embed=True),
    service: NotificationService = Depends(get_notification_service),
) -> NotificationTestResponse:
    if not service.enabled:
        return NotificationTestResponse(
            success=False,
            message="Notifications are disabled. Set NOTIFICATIONS_ENABLED=true to enable.",
        )
    ok = await service.send_test(tag=tag)
    if ok:
        return NotificationTestResponse(success=True, message="Test notification sent successfully.")
    return NotificationTestResponse(success=False, message="Failed to send test notification. Check channels and Apprise service.")


# --- Channel Management ---


@router.get("/channels", response_model=NotificationChannelListResponse)
async def list_channels(
    service: NotificationService = Depends(get_notification_service),
) -> NotificationChannelListResponse:
    docs = await service.list_channels()
    items = [
        NotificationChannelResponse(
            id=str(d["_id"]),
            url=_redact_channel_url(d["url"]),
            tag=d.get("tag", "all"),
            created_at=d.get("created_at"),
        )
        for d in docs
    ]
    return NotificationChannelListResponse(items=items)


@router.post("/channels", response_model=NotificationChannelResponse, status_code=201)
async def add_channel(
    payload: NotificationChannelAddRequest,
    service: NotificationService = Depends(get_notification_service),
) -> NotificationChannelResponse:
    doc = await service.add_channel(payload.url, tag=payload.tag)
    return NotificationChannelResponse(
        id=str(doc["_id"]),
        url=_redact_channel_url(doc["url"]),
        tag=doc.get("tag", "all"),
        created_at=doc["created_at"],
    )


@router.delete("/channels/{channel_id}", status_code=204)
async def remove_channel(
    channel_id: str,
    service: NotificationService = Depends(get_notification_service),
) -> None:
    deleted = await service.remove_channel(channel_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Channel not found")


# --- Notification Rules CRUD ---

VALID_RULE_TYPES = {"event", "saved_search", "vendor", "product", "dql", "scan", "inventory", "sca_malware_alert", "system", "service", "digest"}


def _check_rule(payload: NotificationRuleCreate) -> None:
    if payload.rule_type not in VALID_RULE_TYPES:
        raise HTTPException(
            status_code=400, detail=f"Invalid rule_type. Must be one of: {', '.join(sorted(VALID_RULE_TYPES))}",
        )
    if payload.rule_type == "service":
        unknown = set(payload.event_types) - set(SERVICE_RULE_EVENTS)
        if not payload.event_types or unknown:
            raise HTTPException(
                status_code=400, detail=f"A service rule needs eventTypes from: {', '.join(SERVICE_RULE_EVENTS)}",
            )
    if payload.rule_type == "system":
        unknown = set(payload.event_types) - set(SYSTEM_EVENTS)
        if not payload.event_types or unknown:
            raise HTTPException(
                status_code=400, detail=f"A system rule needs eventTypes from: {', '.join(SYSTEM_EVENTS)}",
            )


@router.get("/rules", response_model=NotificationRuleListResponse)
async def list_rules(
    service: NotificationService = Depends(get_notification_service),
) -> NotificationRuleListResponse:
    rules = await service.list_rules()
    return NotificationRuleListResponse(total=len(rules), items=rules)


@router.post("/rules", response_model=NotificationRuleResponse, status_code=201)
async def create_rule(
    payload: NotificationRuleCreate,
    service: NotificationService = Depends(get_notification_service),
) -> NotificationRuleResponse:
    _check_rule(payload)
    return await service.create_rule(payload)


@router.get("/rules/{rule_id}", response_model=NotificationRuleResponse)
async def get_rule(
    rule_id: str,
    service: NotificationService = Depends(get_notification_service),
) -> NotificationRuleResponse:
    rule = await service.get_rule(rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    return rule


@router.put("/rules/{rule_id}", response_model=NotificationRuleResponse)
async def update_rule(
    rule_id: str,
    payload: NotificationRuleCreate,
    service: NotificationService = Depends(get_notification_service),
) -> NotificationRuleResponse:
    _check_rule(payload)
    result = await service.update_rule(rule_id, payload)
    if result is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    return result


@router.post("/rules/{rule_id}/send-digest", response_model=NotificationTestResponse)
async def send_digest_now(
    rule_id: str,
    service: NotificationService = Depends(get_notification_service),
) -> NotificationTestResponse:
    """Send a digest rule's message for the last seven days now; its weekly slot is unchanged."""
    from app.repositories.notification_rule_repository import NotificationRuleRepository

    rule = await (await NotificationRuleRepository.create()).get(rule_id)
    if rule is None or rule.get("rule_type") != "digest":
        raise HTTPException(status_code=404, detail="Digest rule not found")
    if not service.enabled:
        return NotificationTestResponse(success=False, message="Notifications are turned off.")
    try:
        ok = await service.send_digest(rule)
    except Exception:  # noqa: BLE001
        ok = False
    return NotificationTestResponse(
        success=ok, message="Digest sent." if ok else "The digest could not be sent. Check the channel for this tag.",
    )


@router.delete("/rules/{rule_id}", status_code=204)
async def delete_rule(
    rule_id: str,
    service: NotificationService = Depends(get_notification_service),
) -> None:
    deleted = await service.delete_rule(rule_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Rule not found")


# --- Message Templates CRUD ---


VALID_EVENT_KEYS = {
    "new_vulnerabilities", "scan_completed", "scan_failed", "sync_failed", "watch_rule_match", "inventory_match",
    "sca_malware_alert", *SYSTEM_EVENTS, "service_event", "weekly_digest",
}


@router.get("/templates", response_model=NotificationTemplateListResponse)
async def list_templates(
    service: NotificationService = Depends(get_notification_service),
) -> NotificationTemplateListResponse:
    templates = await service.list_templates()
    return NotificationTemplateListResponse(items=templates)


@router.post("/templates", response_model=NotificationTemplateResponse, status_code=201)
async def create_template(
    payload: NotificationTemplateCreate,
    service: NotificationService = Depends(get_notification_service),
) -> NotificationTemplateResponse:
    if payload.event_key not in VALID_EVENT_KEYS:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid event_key. Must be one of: {', '.join(sorted(VALID_EVENT_KEYS))}",
        )
    return await service.create_template(payload)


@router.put("/templates/{template_id}", response_model=NotificationTemplateResponse)
async def update_template(
    template_id: str,
    payload: NotificationTemplateCreate,
    service: NotificationService = Depends(get_notification_service),
) -> NotificationTemplateResponse:
    if payload.event_key not in VALID_EVENT_KEYS:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid event_key. Must be one of: {', '.join(sorted(VALID_EVENT_KEYS))}",
        )
    result = await service.update_template(template_id, payload)
    if result is None:
        raise HTTPException(status_code=404, detail="Template not found")
    return result


@router.delete("/templates/{template_id}", status_code=204)
async def delete_template(
    template_id: str,
    service: NotificationService = Depends(get_notification_service),
) -> None:
    deleted = await service.delete_template(template_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Template not found")
