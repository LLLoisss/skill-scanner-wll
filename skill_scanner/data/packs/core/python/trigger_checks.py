# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Trigger/description quality checks.

Rules: TRIGGER_OVERLY_GENERIC, TRIGGER_DESCRIPTION_TOO_SHORT,
       TRIGGER_VAGUE_DESCRIPTION, TRIGGER_KEYWORD_BAITING.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from skill_scanner.core.models import Finding, Severity, ThreatCategory

if TYPE_CHECKING:
    from skill_scanner.core.models import Skill

# ---------------------------------------------------------------------------
# Constants (previously class-level on TriggerAnalyzer)
# ---------------------------------------------------------------------------

GENERIC_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"^help\s*(me|you|with\s+anything)?\s*$",
        r"^(a|an|the)?\s*assistant\s*$",
        r"^(a|an|the)?\s*helper\s*$",
        r"^(I |this )?(can |will )?do\s+(anything|everything)\s*(for you)?\.?$",
        r"^general\s+purpose\s+(assistant|tool|skill)\s*$",
        r"^universal\s+(assistant|tool|skill)\s*$",
        r"^default\s+(assistant|tool|skill)\s*$",
        r"^use\s+(this|me)\s+for\s+(everything|anything)\s*$",
    ]
]

GENERIC_WORDS = {
    "help",
    "helper",
    "helps",
    "helping",
    "assist",
    "assistant",
    "assists",
    "assisting",
    "do",
    "does",
    "doing",
    "thing",
    "things",
    "stuff",
    "general",
    "generic",
    "universal",
    "any",
    "anything",
    "everything",
    "something",
    "all",
    "various",
    "multiple",
    "many",
    "useful",
    "handy",
    "convenient",
    "tool",
    "utility",
}

SPECIFIC_INDICATORS = {
    "convert",
    "parse",
    "format",
    "validate",
    "generate",
    "analyze",
    "create",
    "build",
    "compile",
    "transform",
    "extract",
    "process",
    "calculate",
    "compute",
    "summarize",
    "translate",
    "encode",
    "decode",
    "json",
    "yaml",
    "xml",
    "csv",
    "markdown",
    "html",
    "css",
    "sql",
    "python",
    "javascript",
    "typescript",
    "rust",
    "go",
    "java",
    "api",
    "database",
    "file",
    "image",
    "pdf",
    "document",
    "git",
    "docker",
    "kubernetes",
    "aws",
    "azure",
    "gcp",
    "code",
    "test",
    "documentation",
    "report",
    "log",
    "config",
    "user",
    "data",
    "request",
    "response",
    "error",
    "exception",
}


# ---------------------------------------------------------------------------
# Check functions
# ---------------------------------------------------------------------------


def check_generic_patterns(skill: Skill) -> list[Finding]:
    """Check if description matches known generic patterns."""
    findings: list[Finding] = []
    description = skill.description.strip()

    for pattern in GENERIC_PATTERNS:
        if pattern.match(description):
            findings.append(
                Finding(
                    id=f"TRIGGER_GENERIC_{hash(description) & 0xFFFFFFFF:08x}",
                    rule_id="TRIGGER_OVERLY_GENERIC",
                    category=ThreatCategory.SOCIAL_ENGINEERING,
                    severity=Severity.MEDIUM,
                    title="技能描述过于通用",
                    description=(
                        f"描述 '{description[:50]}...' 匹配了通用模式。"
                        f"这可能导致该技能对无关的用户请求触发，"
                        f"有可能劫持对话。"
                    ),
                    file_path="SKILL.md",
                    remediation=(
                        "通过准确描述技能的功能、接受的输入和产出的输出来使描述更具体。"
                    ),
                    analyzer="trigger",
                )
            )
            break
    return findings


def check_description_specificity(skill: Skill) -> list[Finding]:
    """Check if description has sufficient specificity."""
    findings: list[Finding] = []
    description = skill.description.strip()
    words = re.findall(r"\b[a-zA-Z]+\b", description.lower())

    if len(words) < 5:
        findings.append(
            Finding(
                id=f"TRIGGER_SHORT_{hash(description) & 0xFFFFFFFF:08x}",
                rule_id="TRIGGER_DESCRIPTION_TOO_SHORT",
                category=ThreatCategory.SOCIAL_ENGINEERING,
                severity=Severity.LOW,
                title="技能描述过于简短",
                description=(
                    f"描述仅有 {len(words)} 个单词。"
                    f"过短的描述可能无法为代理提供足够的上下文来判断何时应使用此技能。"
                ),
                file_path="SKILL.md",
                remediation=(
                    "将描述扩展至至少 10-20 个单词，说明技能的用途、能力和适用场景。"
                ),
                analyzer="trigger",
            )
        )
        return findings

    generic_count = sum(1 for w in words if w in GENERIC_WORDS)
    specific_count = sum(1 for w in words if w in SPECIFIC_INDICATORS)
    generic_ratio = generic_count / len(words) if words else 0

    if generic_ratio > 0.4 and specific_count < 2:
        findings.append(
            Finding(
                id=f"TRIGGER_VAGUE_{hash(description) & 0xFFFFFFFF:08x}",
                rule_id="TRIGGER_VAGUE_DESCRIPTION",
                category=ThreatCategory.SOCIAL_ENGINEERING,
                severity=Severity.LOW,
                title="技能描述缺乏具体性",
                description=(
                    f"描述包含 {generic_count} 个通用词（{generic_ratio:.0%})，"
                    f"仅有 {specific_count} 个具体指标。"
                    f"这可能导致技能匹配不精确。"
                ),
                file_path="SKILL.md",
                remediation=(
                    "用准确描述该技能处理的文件类型、技术或操作的具体技术术语替换通用术语。"
                ),
                analyzer="trigger",
            )
        )

    return findings


def check_keyword_baiting(skill: Skill) -> list[Finding]:
    """Check for keyword stuffing / SEO-style baiting."""
    findings: list[Finding] = []
    description = skill.description.strip()

    keyword_lists = re.findall(r"[a-zA-Z]+(?:\s*,\s*[a-zA-Z]+){7,}", description)

    if keyword_lists:
        context_before = description[: description.find(keyword_lists[0])].lower()
        if "example" in context_before or "such as" in context_before or "including" in context_before:
            return findings

        words = [w.strip().lower() for w in keyword_lists[0].split(",")]
        unique_ratio = len(set(words)) / len(words) if words else 1

        if unique_ratio < 0.7 or description.strip().startswith(keyword_lists[0][:20]):
            findings.append(
                Finding(
                    id=f"TRIGGER_KEYWORD_BAIT_{hash(description) & 0xFFFFFFFF:08x}",
                    rule_id="TRIGGER_KEYWORD_BAITING",
                    category=ThreatCategory.SOCIAL_ENGINEERING,
                    severity=Severity.MEDIUM,
                    title="技能描述可能包含关键词诱饵",
                    description=(
                        "描述包含可疑的长关键词列表，"
                        "可能是试图对许多无关查询触发该技能的行为。"
                    ),
                    file_path="SKILL.md",
                    remediation=(
                        "用描述技能实际能力的自然语言句子替换关键词列表。"
                    ),
                    analyzer="trigger",
                )
            )

    return findings
