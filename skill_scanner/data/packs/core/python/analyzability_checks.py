# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Analyzability score checks.

Rules: UNANALYZABLE_BINARY, LOW_ANALYZABILITY.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from skill_scanner.core.models import Finding, Severity, ThreatCategory

if TYPE_CHECKING:
    from skill_scanner.core.analyzability import AnalyzabilityReport
    from skill_scanner.core.scan_policy import ScanPolicy


def check_analyzability(report: AnalyzabilityReport, policy: ScanPolicy) -> list[Finding]:
    """Generate findings when analyzability score is below acceptable thresholds.

    Fail-closed: what the scanner cannot inspect should be flagged, not trusted.
    """
    findings: list[Finding] = []

    # -- UNANALYZABLE_BINARY --
    _unanalyzable_enabled = "UNANALYZABLE_BINARY" not in policy.disabled_rules
    _skip_inert = policy.file_classification.skip_inert_extensions
    _inert_exts = set(policy.file_classification.inert_extensions) if _skip_inert else set()
    _doc_indicators = set(policy.rule_scoping.doc_path_indicators)

    for fd in report.file_details:
        if not fd.is_analyzable and fd.skip_reason and "Binary file" in fd.skip_reason:
            if not _unanalyzable_enabled:
                continue
            ext = Path(fd.relative_path).suffix.lower()
            if _skip_inert and ext in _inert_exts:
                continue
            parts = Path(fd.relative_path).parts
            if any(p.lower() in _doc_indicators for p in parts):
                continue
            findings.append(
                Finding(
                    id=f"UNANALYZABLE_BINARY_{fd.relative_path}",
                    rule_id="UNANALYZABLE_BINARY",
                    category=ThreatCategory.POLICY_VIOLATION,
                    severity=Severity.MEDIUM,
                    title="无法分析的二进制文件",
                    description=(
                        f"二进制文件 '{fd.relative_path}' 无法被扫描器检查。"
                        f"原因：{fd.skip_reason}。二进制文件抗拖静态分析，"
                        f"可能包含隐藏功能。"
                    ),
                    file_path=fd.relative_path,
                    remediation=(
                        "用源代码替换二进制文件，或将二进制文件提交到 VirusTotal 进行独立验证 (--use-virustotal)。"
                    ),
                    analyzer="analyzability",
                    metadata={"skip_reason": fd.skip_reason, "weight": fd.weight},
                )
            )

    # -- LOW_ANALYZABILITY --
    if "LOW_ANALYZABILITY" in policy.disabled_rules:
        return findings

    if report.risk_level == "HIGH":
        findings.append(
            Finding(
                id="LOW_ANALYZABILITY_CRITICAL",
                rule_id="LOW_ANALYZABILITY",
                category=ThreatCategory.POLICY_VIOLATION,
                severity=Severity.HIGH,
                title="可分析性得分极低",
                description=(
                    f"仅 {report.score:.0f}% 的技能内容能被分析。"
                    f"{report.total_files} 个文件中有 {report.unanalyzable_files} 个对扫描器不透明。"
                    f"安全评估的置信度较低。"
                ),
                remediation=(
                    "用可检查的源代码替换不透明文件（二进制、加密内容）以提高扫描置信度。"
                ),
                analyzer="analyzability",
                metadata={
                    "score": round(report.score, 1),
                    "unanalyzable_files": report.unanalyzable_files,
                    "total_files": report.total_files,
                    "risk_level": report.risk_level,
                },
            )
        )
    elif report.risk_level == "MEDIUM":
        findings.append(
            Finding(
                id="LOW_ANALYZABILITY_MODERATE",
                rule_id="LOW_ANALYZABILITY",
                category=ThreatCategory.POLICY_VIOLATION,
                severity=Severity.MEDIUM,
                title="可分析性得分中等",
                description=(
                    f"仅 {report.score:.0f}% 的技能内容能被分析。"
                    f"{report.total_files} 个文件中有 {report.unanalyzable_files} 个对扫描器不透明。"
                    f"部分内容无法验证安全性。"
                ),
                remediation="审查不透明文件，尽可能用可检查格式替换。",
                analyzer="analyzability",
                metadata={
                    "score": round(report.score, 1),
                    "unanalyzable_files": report.unanalyzable_files,
                    "total_files": report.total_files,
                    "risk_level": report.risk_level,
                },
            )
        )

    return findings
