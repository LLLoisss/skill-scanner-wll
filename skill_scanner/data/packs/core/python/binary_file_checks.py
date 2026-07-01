# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Binary and archive file detection checks.

Rules: FILE_MAGIC_MISMATCH, ARCHIVE_FILE_DETECTED, BINARY_FILE_DETECTED.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from skill_scanner.core.models import Finding, Severity, ThreatCategory

from ._helpers import generate_finding_id

if TYPE_CHECKING:
    from skill_scanner.core.models import Skill
    from skill_scanner.core.scan_policy import ScanPolicy


def check_binary_files(skill: Skill, policy: ScanPolicy) -> list[Finding]:
    """Check for binary files with tiered asset classification and magic byte validation."""
    from skill_scanner.core.file_magic import check_extension_mismatch

    findings: list[Finding] = []

    INERT_EXTENSIONS = policy.file_classification.inert_extensions
    STRUCTURED_EXTENSIONS = policy.file_classification.structured_extensions
    ARCHIVE_EXTENSIONS = policy.file_classification.archive_extensions

    min_confidence = policy.analysis_thresholds.min_confidence_pct / 100.0

    for skill_file in skill.files:
        file_path_obj = Path(skill_file.relative_path)
        ext = file_path_obj.suffix.lower()
        if file_path_obj.name.endswith(".tar.gz"):
            ext = ".tar.gz"

        # Run file magic mismatch check on ALL files with known extensions
        if skill_file.path.exists():
            mismatch = check_extension_mismatch(skill_file.path, min_confidence=min_confidence)
            if mismatch:
                mismatch_severity, mismatch_desc, magic_match = mismatch
                severity_map = {
                    "CRITICAL": Severity.CRITICAL,
                    "HIGH": Severity.HIGH,
                    "MEDIUM": Severity.MEDIUM,
                }
                findings.append(
                    Finding(
                        id=generate_finding_id("FILE_MAGIC_MISMATCH", skill_file.relative_path),
                        rule_id="FILE_MAGIC_MISMATCH",
                        category=ThreatCategory.OBFUSCATION,
                        severity=severity_map.get(mismatch_severity, Severity.MEDIUM),
                        title="文件扩展名与实际内容类型不匹配",
                        description=mismatch_desc,
                        file_path=skill_file.relative_path,
                        remediation="将文件重命名以匹配其实际内容类型，或如果不安全则将其删除。",
                        analyzer="static",
                        metadata={
                            "actual_type": magic_match.content_type,
                            "actual_family": magic_match.content_family,
                            "claimed_extension": ext,
                            "confidence_score": magic_match.score,
                        },
                    )
                )

        # Only check further if the file is classified as binary
        if skill_file.file_type != "binary":
            continue

        if ext in INERT_EXTENSIONS:
            continue

        if ext in STRUCTURED_EXTENSIONS:
            continue

        if ext in ARCHIVE_EXTENSIONS:
            findings.append(
                Finding(
                    id=generate_finding_id("ARCHIVE_FILE_DETECTED", skill_file.relative_path),
                    rule_id="ARCHIVE_FILE_DETECTED",
                    category=ThreatCategory.POLICY_VIOLATION,
                    severity=Severity.MEDIUM,
                    title="技能包中检测到压缩文件",
                    description=(
                        f"发现压缩文件：{skill_file.relative_path}。"
                        f"压缩文件可能包含隐藏的可执行文件、脚本或其他恶意内容，"
                        f"不解压就无法查看。"
                    ),
                    file_path=skill_file.relative_path,
                    remediation="解压内容并直接包含文件，或说明压缩文件的用途。",
                    analyzer="static",
                )
            )
            continue

        findings.append(
            Finding(
                id=generate_finding_id("BINARY_FILE_DETECTED", skill_file.relative_path),
                rule_id="BINARY_FILE_DETECTED",
                category=ThreatCategory.POLICY_VIOLATION,
                severity=Severity.INFO,
                title="技能包中检测到二进制文件",
                description=(
                    f"发现二进制文件：{skill_file.relative_path}。"
                    f"二进制文件无法通过静态分析进行检查。"
                    f"请考虑使用 Python 或 Bash 脚本以提高透明度。"
                ),
                file_path=skill_file.relative_path,
                remediation="审查二进制文件的必要性，如果可能，用可审计的脚本替换。",
                analyzer="static",
            )
        )

    return findings
