# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""External OSS tool checks (pdfid, oletools, confusable-homoglyphs).

Rules: PDF_STRUCTURAL_THREAT, OFFICE_DOCUMENT_THREAT, HOMOGLYPH_ATTACK.
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING

from skill_scanner.core.models import Finding, Severity, ThreatCategory

from ._helpers import generate_finding_id

if TYPE_CHECKING:
    from skill_scanner.core.models import Skill
    from skill_scanner.core.scan_policy import ScanPolicy

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# PDF structural analysis
# ---------------------------------------------------------------------------


def check_pdf_documents(skill: Skill, policy: ScanPolicy) -> list[Finding]:
    """Scan PDF files using pdfid for structural analysis of suspicious elements."""
    if "PDF_STRUCTURAL_THREAT" in policy.disabled_rules:
        return []

    try:
        from pdfid import pdfid as pdfid_mod  # type: ignore[import-untyped]
    except ImportError:
        logger.debug("pdfid not installed – skipping structural PDF scan")
        return []

    findings: list[Finding] = []

    suspicious_keywords: dict[str, tuple[Severity, str]] = {
        "/JS": (Severity.CRITICAL, "嵌入的 JavaScript 代码"),
        "/JavaScript": (Severity.CRITICAL, "JavaScript 动作字典"),
        "/OpenAction": (Severity.HIGH, "打开时自动执行的动作"),
        "/AA": (Severity.HIGH, "附加动作（自动触发）"),
        "/Launch": (Severity.CRITICAL, "启动外部应用程序"),
        "/EmbeddedFile": (Severity.MEDIUM, "嵌入的文件附件"),
        "/RichMedia": (Severity.MEDIUM, "富媒体内容（Flash/视频）"),
        "/XFA": (Severity.MEDIUM, "XFA 表单（可包含脚本）"),
        "/AcroForm": (Severity.LOW, "交互式表单字段"),
    }

    for sf in skill.files:
        is_pdf = (
            sf.path.suffix.lower() == ".pdf"
            or sf.file_type in ("binary", "other")
            and sf.path.exists()
            and sf.path.stat().st_size > 4
            and sf.path.read_bytes()[:5] == b"%PDF-"
        )
        if not is_pdf or not sf.path.exists():
            continue

        try:
            xml_doc = pdfid_mod.PDFiD(str(sf.path), disarm=False)
            if xml_doc is None:
                continue

            pdfid_elem = xml_doc.getElementsByTagName("PDFiD")
            if pdfid_elem and pdfid_elem[0].getAttribute("IsPDF") != "True":
                continue

            detected: list[tuple[str, int, Severity, str]] = []
            for keyword_elem in xml_doc.getElementsByTagName("Keyword"):
                name = keyword_elem.getAttribute("Name")
                count = int(keyword_elem.getAttribute("Count") or "0")
                if count > 0 and name in suspicious_keywords:
                    severity, desc = suspicious_keywords[name]
                    detected.append((name, count, severity, desc))

            if not detected:
                continue

            _SEV_ORDER = {
                Severity.CRITICAL: 5,
                Severity.HIGH: 4,
                Severity.MEDIUM: 3,
                Severity.LOW: 2,
                Severity.INFO: 1,
            }
            max_severity = max(detected, key=lambda d: _SEV_ORDER.get(d[2], 0))[2]
            keyword_summary = ", ".join(f"{name} ({count}x)" for name, count, _, _ in detected)
            detail_lines = "\n".join(
                f"  - {name}: {desc} (found {count} occurrence(s))" for name, count, _, desc in detected
            )

            findings.append(
                Finding(
                    id=generate_finding_id("PDF_STRUCTURAL_THREAT", sf.relative_path),
                    rule_id="PDF_STRUCTURAL_THREAT",
                    category=ThreatCategory.COMMAND_INJECTION,
                    severity=max_severity,
                    title="PDF 文件包含可疑的结构元素",
                    description=(
                        f"对 '{sf.relative_path}' 的结构分析检测到 "
                        f"可疑的 PDF 关键字：{keyword_summary}。\n{detail_lines}\n"
                        f"这些元素可在打开 PDF 时执行代码。"
                    ),
                    file_path=sf.relative_path,
                    remediation=(
                        "从 PDF 文件中删除 JavaScript 动作和自动执行触发器。"
                        "技能包中的 PDF 文件应仅包含静态内容。"
                    ),
                    analyzer="static",
                    metadata={
                        "detected_keywords": {name: count for name, count, _, _ in detected},
                        "analysis_method": "pdfid_structural",
                    },
                )
            )

        except Exception as e:
            logger.debug("pdfid analysis failed for %s: %s", sf.relative_path, e)

    return findings


# ---------------------------------------------------------------------------
# Office document analysis
# ---------------------------------------------------------------------------


def check_office_documents(skill: Skill, policy: ScanPolicy) -> list[Finding]:
    """Scan Office documents for VBA macros and suspicious OLE indicators."""
    if "OFFICE_DOCUMENT_THREAT" in policy.disabled_rules:
        return []

    try:
        from oletools.oleid import OleID  # type: ignore[import-untyped]
    except ImportError:
        logger.debug("oletools not installed – skipping Office document scan")
        return []

    findings: list[Finding] = []

    office_extensions = {
        ".doc",
        ".docx",
        ".docm",
        ".xls",
        ".xlsx",
        ".xlsm",
        ".ppt",
        ".pptx",
        ".pptm",
        ".odt",
        ".ods",
        ".odp",
    }

    for sf in skill.files:
        ext = sf.path.suffix.lower()
        if ext not in office_extensions or not sf.path.exists():
            continue

        try:
            oid = OleID(str(sf.path))
            indicators = oid.check()

            has_macros = False
            is_encrypted = False
            suspicious_indicators: list[str] = []

            for indicator in indicators:
                ind_id = getattr(indicator, "id", "")
                ind_value = getattr(indicator, "value", None)

                if ind_id == "vba_macros" and ind_value:
                    has_macros = True
                    suspicious_indicators.append(f"VBA 宏已检测到：{ind_value}")
                elif ind_id == "xlm_macros" and ind_value:
                    has_macros = True
                    suspicious_indicators.append(f"XLM/Excel4 宏已检测到：{ind_value}")
                elif ind_id == "encrypted" and ind_value:
                    is_encrypted = True
                    suspicious_indicators.append(f"文档已加密：{ind_value}")
                elif ind_id == "flash" and ind_value:
                    suspicious_indicators.append(f"嵌入的 Flash 内容：{ind_value}")
                elif ind_id == "ObjectPool" and ind_value:
                    suspicious_indicators.append(f"嵌入的 OLE 对象：{ind_value}")
                elif ind_id == "ext_rels" and ind_value:
                    suspicious_indicators.append(f"外部关联关系：{ind_value}")

            if not suspicious_indicators:
                continue

            if has_macros:
                severity = Severity.CRITICAL
                title = "Office 文档包含 VBA 宏"
            elif is_encrypted:
                severity = Severity.HIGH
                title = "Office 文档已加密（阻砸分析）"
            else:
                severity = Severity.MEDIUM
                title = "Office 文档包含可疑指标"

            findings.append(
                Finding(
                    id=generate_finding_id("OFFICE_DOCUMENT_THREAT", sf.relative_path),
                    rule_id="OFFICE_DOCUMENT_THREAT",
                    category=ThreatCategory.SUPPLY_CHAIN_ATTACK,
                    severity=severity,
                    title=title,
                    description=(
                        f"对 '{sf.relative_path}' 的分析检测到：\n"
                        + "\n".join(f"  - {s}" for s in suspicious_indicators)
                        + "\n修辞性 Office 文档中的恶意宏可在代理处理文件时执行代码。"
                    ),
                    file_path=sf.relative_path,
                    remediation=(
                        "从 Office 文档中删除 VBA 宏。使用纯文本、"
                        "Markdown 或无宏格式（.docx、.xlsx）替代。"
                    ),
                    analyzer="static",
                    metadata={
                        "has_macros": has_macros,
                        "is_encrypted": is_encrypted,
                        "indicators": suspicious_indicators,
                        "analysis_method": "oletools_oleid",
                    },
                )
            )

        except Exception as e:
            logger.debug("oleid analysis failed for %s: %s", sf.relative_path, e)

    return findings


# ---------------------------------------------------------------------------
# Homoglyph attack detection
# ---------------------------------------------------------------------------


def check_homoglyph_attacks(skill: Skill, policy: ScanPolicy) -> list[Finding]:
    """Detect Unicode homoglyph attacks in code files."""
    try:
        from confusable_homoglyphs import confusables  # type: ignore[import-untyped]
    except ImportError:
        logger.debug("confusable-homoglyphs not installed – skipping homoglyph check")
        return []

    findings: list[Finding] = []

    code_file_types = {"python", "bash"}
    _CODE_TOKEN_RE = re.compile(r"[=\(\)\[\]\{\};]|import |def |class |if |for |while |return |print\(")

    for sf in skill.files:
        if sf.file_type not in code_file_types:
            continue

        content = sf.read_content()
        if not content:
            continue

        dangerous_lines: list[tuple[int, str, list[dict]]] = []

        for line_num, line in enumerate(content.split("\n"), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue
            if stripped.isascii():
                continue
            if not _CODE_TOKEN_RE.search(stripped):
                continue

            result = confusables.is_dangerous(stripped, preferred_aliases=["LATIN"])
            if result:
                dangerous_lines.append((line_num, stripped, result))

        min_dangerous_lines = policy.analysis_thresholds.min_dangerous_lines
        if len(dangerous_lines) < min_dangerous_lines:
            continue

        reported = dangerous_lines[:5]
        line_details = "\n".join(f"  - Line {ln}: {text[:80]}" for ln, text, _ in reported)
        extra = ""
        if len(dangerous_lines) > 5:
            extra = f"\n  ... and {len(dangerous_lines) - 5} more lines"

        findings.append(
            Finding(
                id=generate_finding_id("HOMOGLYPH_ATTACK", sf.relative_path),
                rule_id="HOMOGLYPH_ATTACK",
                category=ThreatCategory.OBFUSCATION,
                severity=Severity.HIGH,
                title="代码中检测到 Unicode 同形字符",
                description=(
                    f"文件 '{sf.relative_path}' 包含来自混合 Unicode 脚本、视觉上与 ASCII 字母相同的字符。"
                    f"此技术可被用于绕过基于模式匹配的安全规则。\n"
                    f"{line_details}{extra}"
                ),
                file_path=sf.relative_path,
                line_number=reported[0][0],
                remediation=(
                    "将所有非 ASCII 类似字符替换为对应的 ASCII 字符。"
                    "所有代码应使用标准拉丁字符。"
                ),
                analyzer="static",
                metadata={
                    "affected_lines": len(dangerous_lines),
                    "analysis_method": "confusable_homoglyphs",
                },
            )
        )

    return findings
