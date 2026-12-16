"""Unified ScanTask / FindingRecord contracts (v3 §12)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from atlasec.core import security

VERIFICATION_STATES = (
    "observed",
    "inferred",
    "suspected",
    "confirmed",
    "needs_authorization",
    "not_tested",
    "no_safe_verification",
)
REVIEW_STATES = ("open", "dismissed", "accepted_risk")
CVE_STATES = (
    "candidate_version_match",
    "route_reachable",
    "lab_verified",
    "no_safe_verification",
)
GATES = ("L1", "L2", "L3")


class ContractError(ValueError):
    pass


def _text(value, limit=256):
    if value is None:
        return ""
    return str(value)[:limit]


@dataclass
class ScanTask:
    task_id: str
    project: str
    asset_id: str
    target: str
    capability: str
    engine: str
    profile: str = ""
    gate: str = "L2"
    authorization_id: str = ""
    campaign_id: str = ""
    parameters: dict = field(default_factory=dict)
    created_at: int = 0

    def validate(self):
        for field_name in ("task_id", "project", "asset_id", "target", "capability", "engine"):
            if not getattr(self, field_name):
                raise ContractError(f"ScanTask 缺少 {field_name}")
        if self.gate not in GATES:
            raise ContractError("无效门禁级别")
        if self.gate in ("L2", "L3") and not self.authorization_id:
            raise ContractError("主动任务必须绑定 authorization_id")
        if self.gate != "L1":
            try:
                host = security.target_host(self.target)
            except security.ScopeError as exc:
                raise ContractError(str(exc)) from exc
            if self.gate == "L3" and not self.parameters.get("sandbox"):
                raise ContractError("L3 任务必须显式标记 sandbox=true")
            if self.gate == "L2" and not host:
                raise ContractError("目标为空")
        if set(self.parameters) & {"cookie", "authorization", "password", "raw_body"}:
            raise ContractError("任务参数不得携带 Cookie/凭据/原始请求体")
        return self

    def to_dict(self):
        return asdict(self)


@dataclass
class FindingRecord:
    project: str
    asset_id: str
    engine: str
    rule_id: str
    normalized_path: str
    param: str = ""
    engine_version: str = ""
    engine_digest: str = ""
    profile: str = ""
    gate: str = "L2"
    layer: str = "web"
    tag: str = "other"
    severity: str = "info"
    title: str = ""
    verification_state: str = "suspected"
    review_state: str = "open"
    cwe: str = ""
    cve_refs: list = field(default_factory=list)
    route_ref: dict = field(default_factory=dict)
    tool_ref: dict = field(default_factory=dict)
    scope_ref: dict = field(default_factory=dict)
    composition_refs: list = field(default_factory=list)
    evidence_refs: list = field(default_factory=list)
    sanitized_evidence: str = ""
    fingerprint: str = ""
    ai_annotation: dict | None = None

    def validate(self):
        if self.verification_state not in VERIFICATION_STATES:
            raise ContractError("无效验证状态")
        if self.review_state not in REVIEW_STATES:
            raise ContractError("无效复核状态")
        if self.gate not in GATES:
            raise ContractError("无效门禁级别")
        if self.severity not in ("critical", "warning", "info"):
            raise ContractError("无效严重度")
        if not self.project or not self.asset_id or not self.engine:
            raise ContractError("发现缺少项目/资产/引擎")
        if not self.fingerprint:
            raise ContractError("发现缺少指纹")
        if self.verification_state == "confirmed":
            refs = [
                r
                for r in self.evidence_refs
                if isinstance(r, str) and not r.startswith("inference:")
            ]
            if not refs:
                raise ContractError("无证据不得标记 confirmed")
        if not self.evidence_refs:
            self.evidence_refs = [f"inference:{self.fingerprint[:16]}"]
        return self

    def to_dict(self):
        self.validate()
        return asdict(self)
