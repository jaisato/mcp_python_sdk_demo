"""Paquetes y vulnerabilidades sueltos."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Path, Query

from depsentinel.entrypoints.http.deps import ContainerDep, PrincipalDep
from depsentinel.entrypoints.presenters import package_report_out, vulnerability_out
from depsentinel.entrypoints.schemas import (
    POLICY_PATTERN,
    VULN_ID_PATTERN,
    EcosystemName,
    PackageReportOut,
    VulnerabilityOut,
)

router = APIRouter(prefix="/api/v1", tags=["paquetes"])


@router.get(
    "/packages/{ecosystem}/{name:path}/versions/{version}",
    summary="Vulnerabilidades y licencia de una versión de paquete",
    response_model=PackageReportOut,
)
async def check_package(
    ecosystem: EcosystemName,
    name: Annotated[str, Path(min_length=1, max_length=214)],
    version: Annotated[str, Path(min_length=1, max_length=128)],
    principal: PrincipalDep,
    container: ContainerDep,
    policy: Annotated[str, Query(pattern=POLICY_PATTERN)] = "default",
) -> PackageReportOut:
    report = await container.packages.check(principal, ecosystem, name, version, policy)
    return package_report_out(report)


@router.get(
    "/vulnerabilities/{vulnerability_id}", summary="Detalle de una vulnerabilidad", response_model=VulnerabilityOut
)
async def explain_vulnerability(
    vulnerability_id: Annotated[str, Path(pattern=VULN_ID_PATTERN)], principal: PrincipalDep, container: ContainerDep
) -> VulnerabilityOut:
    return vulnerability_out(await container.packages.explain(principal, vulnerability_id))
