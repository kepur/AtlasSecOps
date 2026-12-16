"""Provider boundary for local checks and future distributed monitoring."""

from dataclasses import asdict, dataclass
from typing import Protocol

from atlasec.modules.monitors.checks import check


@dataclass(frozen=True, slots=True)
class ProbeSite:
    node_id: str
    country_code: str | None = None
    region: str | None = None
    city: str | None = None
    network_asn: int | None = None


class ProbeProvider(Protocol):
    site: ProbeSite

    def measure(self, asset: dict) -> dict: ...


class LocalProvider:
    site = ProbeSite("local")

    def measure(self, asset):
        return check(asset)


def observe(provider: ProbeProvider, asset: dict) -> dict:
    """Site metadata belongs to the observer, never to the target or its IDC."""
    result = provider.measure(asset)
    return {**result, "site": asdict(provider.site)}


def observation_key(asset_key: str, site: ProbeSite) -> str:
    if site.node_id == "local":
        return asset_key
    return f"{asset_key}@{site.node_id}"
