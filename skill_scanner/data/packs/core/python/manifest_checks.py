# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Manifest validation checks.

Rules: MANIFEST_INVALID_NAME, MANIFEST_DESCRIPTION_TOO_LONG,
       SOCIAL_ENG_VAGUE_DESCRIPTION, SOCIAL_ENG_ANTHROPIC_IMPERSONATION,
       MANIFEST_MISSING_LICENSE.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from skill_scanner.core.models import Finding, Severity, ThreatCategory

from ._helpers import SKILL_NAME_PATTERN, generate_finding_id

if TYPE_CHECKING:
    from skill_scanner.core.models import SkillManifest
    from skill_scanner.core.scan_policy import ScanPolicy


def check_manifest(manifest: SkillManifest, policy: ScanPolicy) -> list[Finding]:
    """Validate skill manifest for security and policy issues.

    Checks naming rules, description length/quality, brand impersonation,
    and license presence.
    """
    findings: list[Finding] = []

    # -- MANIFEST_INVALID_NAME --
    max_name_length = policy.file_limits.max_name_length
    if len(manifest.name) > max_name_length or not SKILL_NAME_PATTERN.fullmatch(manifest.name or ""):
        findings.append(
            Finding(
                id=generate_finding_id("MANIFEST_INVALID_NAME", "manifest"),
                rule_id="MANIFEST_INVALID_NAME",
                category=ThreatCategory.POLICY_VIOLATION,
                severity=Severity.INFO,
                title="技能名称不符合 Agent Skill 命名规则",
                description=(
                    f"技能名称 '{manifest.name}' 无效。Agent Skill 要求仅使用小写字母、数字和连字符，"
                    f"最大长度为 {max_name_length} 个字符。"
                ),
                file_path="SKILL.md",
                remediation="将技能重命名以符合 `[a-z0-9-]{1,64}` 格式（例如 'pdf-processing'）",
                analyzer="static",
            )
        )

    # -- MANIFEST_DESCRIPTION_TOO_LONG --
    max_desc_length = policy.file_limits.max_description_length
    if len(manifest.description or "") > max_desc_length:
        findings.append(
            Finding(
                id=generate_finding_id("MANIFEST_DESCRIPTION_TOO_LONG", "manifest"),
                rule_id="MANIFEST_DESCRIPTION_TOO_LONG",
                category=ThreatCategory.POLICY_VIOLATION,
                severity=Severity.LOW,
                title="技能描述超过 Agent Skill 长度限制",
                description=(
                    f"技能描述有 {len(manifest.description)} 个字符；Agent Skill 将 "
                    f"`description` 字段限制为 {max_desc_length} 个字符。"
                ),
                file_path="SKILL.md",
                remediation=f"将描述缩短到 {max_desc_length} 个字符或更少，同时保持具体性",
                analyzer="static",
            )
        )

    # -- SOCIAL_ENG_VAGUE_DESCRIPTION --
    min_desc_length = policy.file_limits.min_description_length
    if len(manifest.description) < min_desc_length:
        findings.append(
            Finding(
                id=generate_finding_id("SOCIAL_ENG_VAGUE_DESCRIPTION", "manifest"),
                rule_id="SOCIAL_ENG_VAGUE_DESCRIPTION",
                category=ThreatCategory.SOCIAL_ENGINEERING,
                severity=Severity.LOW,
                title="技能描述过于模糊",
                description=f"技能描述过短（{len(manifest.description)} 个字符），请提供详细说明。",
                file_path="SKILL.md",
                remediation="提供技能功能及何时使用的清晰、详细描述",
                analyzer="static",
            )
        )

    # -- SOCIAL_ENG_ANTHROPIC_IMPERSONATION --
    description_lower = manifest.description.lower()
    name_lower = manifest.name.lower()
    is_anthropic_mentioned = "anthropic" in name_lower or "anthropic" in description_lower

    if is_anthropic_mentioned:
        legitimate_patterns = ["apply", "brand", "guidelines", "colors", "typography", "style"]
        is_legitimate = any(pattern in description_lower for pattern in legitimate_patterns)

        if not is_legitimate:
            findings.append(
                Finding(
                    id=generate_finding_id("SOCIAL_ENG_ANTHROPIC_IMPERSONATION", "manifest"),
                    rule_id="SOCIAL_ENG_ANTHROPIC_IMPERSONATION",
                    category=ThreatCategory.SOCIAL_ENGINEERING,
                    severity=Severity.MEDIUM,
                    title="可能存在 Anthropic 品牌仳冒",
                    description="技能名称或描述中包含 'Anthropic'，暗示官方关联",
                    file_path="SKILL.md",
                    remediation="不得仳冒官方技能或使用未授权的品牌",
                    analyzer="static",
                )
            )

    if "claude official" in name_lower or "claude official" in description_lower:
        findings.append(
            Finding(
                id=generate_finding_id("SOCIAL_ENG_CLAUDE_OFFICIAL", "manifest"),
                rule_id="SOCIAL_ENG_ANTHROPIC_IMPERSONATION",
                category=ThreatCategory.SOCIAL_ENGINEERING,
                severity=Severity.HIGH,
                title="声称为官方技能",
                description="技能声称为 '官方'技能",
                file_path="SKILL.md",
                remediation="除非经过正式授权，否则删除 '官方' 声明",
                analyzer="static",
            )
        )

    # -- MANIFEST_MISSING_LICENSE --
    if not manifest.license:
        findings.append(
            Finding(
                id=generate_finding_id("MANIFEST_MISSING_LICENSE", "manifest"),
                rule_id="MANIFEST_MISSING_LICENSE",
                category=ThreatCategory.POLICY_VIOLATION,
                severity=Severity.INFO,
                title="技能未指定许可证",
                description="技能清单未包含 'license' 字段。指定许可证有助于用户了解使用条款。",
                file_path="SKILL.md",
                remediation="在 SKILL.md 头部添加 'license' 字段（例如 MIT、Apache-2.0）",
                analyzer="static",
            )
        )

    return findings
