"""MCP tools for the followed services (SaaS) of the inventory.

Read only: what a service's status page says now, its open incidents, its
security notices and the CERT advisories that name it. Following a service makes
the backend fetch the URLs it is given, so adding one stays in the web UI.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from mcp.server.fastmcp import FastMCP

from app.core.config import settings
from app.mcp.audit import log_tool_invocation
from app.mcp.auth import mcp_client_id
from app.mcp.security import sanitize_search_input
from app.mcp.server import get_rate_limiter

_KINDS = ("incident", "maintenance", "security", "mention")
_STATES = ("operational", "maintenance", "minor", "major", "critical", "unknown")


def register(mcp: FastMCP) -> None:
    """Register the followed-service tools on the MCP server."""

    async def _refused(tool: str, inputs: dict[str, Any], started_at: datetime) -> str | None:
        if get_rate_limiter().check(mcp_client_id.get()):
            return None
        await log_tool_invocation(
            tool_name=tool, inputs=inputs, success=False, error="Rate limit exceeded", started_at=started_at,
        )
        return "Rate limit exceeded."

    @mcp.tool()
    async def list_followed_services(
        search: str | None = None,
        state: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List the SaaS services the organisation follows (Inventory -> Services).

        Each service has `state` from its public status page (`operational`,
        `maintenance`, `minor`, `major`, `critical`, `unknown` when no status page
        is readable), `openEvents` (incidents and maintenances going on now),
        `upcomingEvents`, `lastSecurity` (newest security notice from its feeds or CSAF sources),
        `security30d` / `mentions30d` (notices and CERT advisories naming it in 30
        days), `critical` (business critical), `owner` and the components followed.

        Filters: `search` (name, vendor, owner, notes), `state`.

        Examples:
        - list_followed_services(state="major") — services with a major incident now
        - list_followed_services(search="github")
        """
        tool = "list_followed_services"
        started_at = datetime.now(tz=UTC)
        inputs = {"search": search, "state": state, "limit": limit}
        refused = await _refused(tool, inputs, started_at)
        if refused:
            return {"error": refused}
        if state and state not in _STATES:
            await log_tool_invocation(tool_name=tool, inputs=inputs, success=False, error="bad state", started_at=started_at)
            return {"error": f"state must be one of: {', '.join(_STATES)}."}
        from app.services.followed_service_service import get_followed_service_service

        listing = await (await get_followed_service_service()).list_services()
        needle = sanitize_search_input(search).lower() if search else ""
        items = []
        for service in listing.items:
            hay = " ".join(str(v or "") for v in (service.name, service.vendor, service.owner, service.notes)).lower()
            if needle and needle not in hay:
                continue
            if state and service.state != state:
                continue
            items.append(service.model_dump(by_alias=True, mode="json", exclude={"page_components"}))
        items = items[: max(1, min(limit, settings.mcp_max_results))]
        await log_tool_invocation(tool_name=tool, inputs=inputs, result_count=len(items), started_at=started_at)
        return {"total": len(items), "watchEnabled": listing.watch_enabled, "services": items}

    @mcp.tool()
    async def get_service_events(
        service: str | None = None,
        kinds: list[str] | None = None,
        days: int = 30,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Incidents, maintenances, security notices and CERT mentions of followed services, newest first.

        `service` is a service id or name (case-insensitive); left out, every
        followed service. `kinds` narrows to incident, maintenance, security or
        mention. Incidents carry `status` (investigating ... resolved), `impact`
        (none/minor/major/critical; null when the page does not say) and
        `components`; security notices `cveIds` and `severity` (worst of the
        named CVEs Hecate knows); mentions `origin` (the advisory feed). Open
        incidents are included even when they started before `days`.

        Examples:
        - get_service_events(service="GitHub", kinds=["incident"], days=7)
        - get_service_events(kinds=["security"])
        """
        tool = "get_service_events"
        started_at = datetime.now(tz=UTC)
        inputs = {"service": service, "kinds": kinds, "days": days, "limit": limit}
        refused = await _refused(tool, inputs, started_at)
        if refused:
            return {"error": refused}
        if kinds and set(kinds) - set(_KINDS):
            await log_tool_invocation(tool_name=tool, inputs=inputs, success=False, error="bad kinds", started_at=started_at)
            return {"error": f"kinds must be from: {', '.join(_KINDS)}."}
        from app.services.followed_service_service import get_followed_service_service

        svc = await get_followed_service_service()
        service_id = None
        if service:
            wanted = service.strip().casefold()
            match = next(
                (s for s in await svc.services.list_all() if str(s["_id"]) == service.strip() or s.get("name_key") == wanted),
                None,
            )
            if match is None:
                await log_tool_invocation(
                    tool_name=tool, inputs=inputs, success=False, error="unknown service", started_at=started_at,
                )
                return {"error": f"No followed service {service!r}; see list_followed_services."}
            service_id = str(match["_id"])
        events = await svc.list_events(
            days=max(1, min(days, 365)), service_id=service_id, kinds=kinds or None,
            limit=max(1, min(limit, settings.mcp_max_results)),
        )
        items = [e.model_dump(by_alias=True, mode="json") for e in events][: max(1, min(limit, settings.mcp_max_results))]
        await log_tool_invocation(tool_name=tool, inputs=inputs, result_count=len(items), started_at=started_at)
        return {"total": len(items), "events": items}
