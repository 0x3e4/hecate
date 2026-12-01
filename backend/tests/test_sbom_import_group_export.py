"""SBOM import and export details from GitHub issues #2 and #3.

- The export gives an imported component's own properties back (Trivy's
  source package), so a re-import still matches distribution packages.
- Component names in the export are decoded (``libstdc++6``, not
  ``libstdc%2B%2B6``), and ``group`` is only the npm scope, Maven groupId or
  Composer vendor, never a distribution.
- An import can set the target's application group.
- A container push stays an SCA target instead of becoming an inventory system.
"""
from __future__ import annotations

from typing import Any

import pytest

from app.repositories.inventory_repository import InventoryRepository
from app.repositories.inventory_system_repository import InventorySystemRepository
from app.repositories.scan_target_repository import ScanTargetRepository
from app.schemas.inventory_system import InventorySystemCreateRequest
from app.services.inventory_system_service import InventorySystemService
from app.services.sbom_export import _cdx_component, build_cyclonedx_json
from app.services.scan_parser import MAX_KEPT_PROPERTIES, imported_properties, parse_cyclonedx_sbom

from tests.fake_mongo import FakeCollection
from tests.test_scan_report_import import _service


TRIVY_PROPS = [
    {"name": "aquasecurity:trivy:PkgType", "value": "debian"},
    {"name": "aquasecurity:trivy:SrcName", "value": "gcc-12"},
    {"name": "aquasecurity:trivy:SrcVersion", "value": "12.2.0"},
    {"name": "aquasecurity:trivy:SrcRelease", "value": "14"},
]


def _sbom() -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {"type": "library", "name": "libstdc++6", "version": "12.2.0-14",
             "purl": "pkg:deb/debian/libstdc%2B%2B6@12.2.0-14?arch=amd64&distro=debian-12",
             "properties": [*TRIVY_PROPS, {"name": "hecate:scope", "value": "runtime"}]},
            {"type": "library", "name": "@angular/core", "version": "17.0.0", "purl": "pkg:npm/%40angular/core@17.0.0"},
        ],
    }


# ---------------------------------------------------------------- properties


def test_imported_properties_keep_other_tools_bounded() -> None:
    comp = {"properties": [
        *TRIVY_PROPS,
        {"name": "hecate:scope", "value": "dev"},
        {"name": "", "value": "x"},
        {"name": "nested", "value": {"a": 1}},
        {"name": "n", "value": 3},
        "junk",
    ]}
    kept = imported_properties(comp)
    assert kept is not None
    assert [p["name"] for p in kept] == [p["name"] for p in TRIVY_PROPS] + ["n"]
    assert kept[-1] == {"name": "n", "value": "3"}
    many = {"properties": [{"name": f"p{i}", "value": "x" * 5000} for i in range(100)]}
    bounded = imported_properties(many) or []
    assert len(bounded) == MAX_KEPT_PROPERTIES
    assert len(bounded[0]["value"]) == 1000
    assert imported_properties({"properties": []}) is None


def test_scanned_sboms_keep_no_properties() -> None:
    components, _ = parse_cyclonedx_sbom(_sbom(), "s", "t")
    assert all(c.properties is None for c in components)
    imported, _ = parse_cyclonedx_sbom(_sbom(), "s", "t", keep_properties=True)
    libstdc = next(c for c in imported if c.name == "libstdc++6")
    assert libstdc.properties == TRIVY_PROPS


def test_export_gives_imported_properties_back_once() -> None:
    comp = {"name": "libstdc++6", "version": "12.2.0-14", "type": "deb",
            "purl": "pkg:deb/debian/libstdc%2B%2B6@12.2.0-14", "properties": TRIVY_PROPS}
    out = _cdx_component(comp, "ref-1")
    names = [p["name"] for p in out["properties"]]
    assert names == ["hecate:packageType", *(p["name"] for p in TRIVY_PROPS)]


# ---------------------------------------------------------------- names and groups


@pytest.mark.parametrize(
    ("purl", "name", "group", "expected"),
    [
        ("pkg:deb/debian/libstdc%2B%2B6@12.2.0-14", "libstdc++6", None, "libstdc++6"),
        ("pkg:npm/%40angular/core@17.0.0", "@angular/core", "@angular", "core"),
        ("pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0", "log4j-core", "org.apache.logging.log4j", "log4j-core"),
        ("pkg:composer/symfony/http-kernel@6.0.0", "symfony/http-kernel", "symfony", "http-kernel"),
        ("pkg:golang/github.com/gin-gonic/gin@v1.9.0", "github.com/gin-gonic/gin", None, "github.com/gin-gonic/gin"),
        ("pkg:rpm/redhat/glibc@2.34", "glibc", None, "glibc"),
    ],
)
def test_export_names_are_decoded_and_groups_only_where_they_are_one(
    purl: str, name: str, group: str | None, expected: str,
) -> None:
    out = _cdx_component({"name": name, "version": "1", "type": "library", "purl": purl}, "ref")
    assert out["name"] == expected
    assert out.get("group") == group


def test_exported_document_round_trips_through_the_import() -> None:
    components, _ = parse_cyclonedx_sbom(_sbom(), "s", "t", keep_properties=True)
    doc = build_cyclonedx_json({"target_name": "web-01"}, None, [c.model_dump() for c in components])
    again, _ = parse_cyclonedx_sbom(doc, "s2", "t", keep_properties=True)
    libstdc = next(c for c in again if c.name == "libstdc++6")
    assert libstdc.properties == TRIVY_PROPS
    assert libstdc.purl == "pkg:deb/debian/libstdc%2B%2B6@12.2.0-14?arch=amd64&distro=debian-12"


# ---------------------------------------------------------------- group on import


async def test_import_sets_the_group_on_a_new_target(monkeypatch: pytest.MonkeyPatch) -> None:
    service, stored = _service(monkeypatch, [])
    result = await service.import_sbom(_sbom(), target_id="k8s:prod/shop/web/nginx", group="  prod/shop  ")
    assert stored["targets"][result["target_id"]]["group"] == "prod/shop"
    libstdc = next(c for c in stored["components"] if c.name == "libstdc++6")
    assert libstdc.properties == TRIVY_PROPS


async def test_import_changes_the_group_only_when_given(monkeypatch: pytest.MonkeyPatch) -> None:
    service, stored = _service(monkeypatch, [])
    stored["targets"]["k8s:a"] = {"_id": "k8s:a", "type": "sbom-import", "name": "a", "group": "old"}
    changes: list[tuple[str, str | None]] = []

    async def update_group(target_id: str, group: str | None) -> bool:
        changes.append((target_id, group))
        return True

    service.target_repo.update_group = update_group
    await service.import_sbom(_sbom(), target_id="k8s:a")
    await service.import_sbom(_sbom(), target_id="k8s:a", group="   ")
    await service.import_sbom(_sbom(), target_id="k8s:a", group="old")
    assert changes == []
    await service.import_sbom(_sbom(), target_id="k8s:a", group="prod/shop")
    assert changes == [("k8s:a", "prod/shop")]


# ---------------------------------------------------------------- containers stay targets


def _systems(targets: list[dict[str, Any]]) -> InventorySystemService:
    return InventorySystemService(
        InventorySystemRepository(FakeCollection(unique=("name_key",))),
        ScanTargetRepository(FakeCollection(targets)),
        InventoryRepository(FakeCollection([])),
    )


async def test_a_container_push_makes_no_system() -> None:
    svc = _systems([{"_id": "k8s:a", "type": "sbom-import", "name": "a", "kind": "container"}])
    assert await svc.link_import("k8s:a", "a", "container", "internet") is None
    assert await svc.backfill_from_targets() == 0
    assert (await svc.repo()).collection.docs == []


async def test_hosts_nodes_and_other_still_become_systems() -> None:
    svc = _systems([])
    for kind in ("host", "kubernetes-node", "other"):
        assert await svc.link_import(f"sbom-import-{kind}", kind, kind, None) is not None


async def test_a_named_system_still_takes_a_container_push() -> None:
    svc = _systems([])
    created = await svc.create_system(InventorySystemCreateRequest(name="edge-proxy", kind="container"))
    assert await svc.link_import("sbom-import-edge-proxy", "edge-proxy", "container", None) == created.id
