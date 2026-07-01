# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Allowed-tools violation checks.

Rules: ALLOWED_TOOLS_READ_VIOLATION, ALLOWED_TOOLS_WRITE_VIOLATION,
       ALLOWED_TOOLS_BASH_VIOLATION, ALLOWED_TOOLS_GREP_VIOLATION,
       ALLOWED_TOOLS_GLOB_VIOLATION, ALLOWED_TOOLS_NETWORK_USAGE.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from skill_scanner.core.models import Finding, Severity, ThreatCategory

from ._helpers import (
    GLOB_PATTERNS,
    GREP_PATTERNS,
    READ_PATTERNS,
    WRITE_PATTERNS,
    generate_finding_id,
)

if TYPE_CHECKING:
    from skill_scanner.core.models import Skill


# ---------------------------------------------------------------------------
# Internal code-behaviour detectors
# ---------------------------------------------------------------------------


def _code_reads_files(skill: Skill) -> bool:
    for skill_file in skill.get_scripts():
        content = skill_file.read_content()
        for pattern in READ_PATTERNS:
            if pattern.search(content):
                return True
    return False


def _code_writes_files(skill: Skill) -> bool:
    for skill_file in skill.get_scripts():
        content = skill_file.read_content()
        for pattern in WRITE_PATTERNS:
            if pattern.search(content):
                return True
    return False


def _code_executes_bash(skill: Skill) -> bool:
    bash_indicators = [
        "subprocess.run",
        "subprocess.call",
        "subprocess.Popen",
        "subprocess.check_output",
        "os.system",
        "os.popen",
        "commands.getoutput",
        "shell=True",
    ]
    if any(f.file_type == "bash" for f in skill.files):
        return True
    for skill_file in skill.get_scripts():
        content = skill_file.read_content()
        if any(indicator in content for indicator in bash_indicators):
            return True
    return False


def _code_uses_grep(skill: Skill) -> bool:
    for skill_file in skill.get_scripts():
        content = skill_file.read_content()
        for pattern in GREP_PATTERNS:
            if pattern.search(content):
                return True
    return False


def _code_uses_glob(skill: Skill) -> bool:
    for skill_file in skill.get_scripts():
        content = skill_file.read_content()
        for pattern in GLOB_PATTERNS:
            if pattern.search(content):
                return True
    return False


def _code_uses_network(skill: Skill) -> bool:
    network_indicators = [
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.patch",
        "urllib.request",
        "urllib.urlopen",
        "http.client",
        "httpx.",
        "aiohttp.",
        "socket.connect",
        "socket.create_connection",
    ]
    for skill_file in skill.get_scripts():
        content = skill_file.read_content()
        if any(indicator in content for indicator in network_indicators):
            return True
    return False


# ---------------------------------------------------------------------------
# Main check
# ---------------------------------------------------------------------------


def check_allowed_tools_violations(skill: Skill) -> list[Finding]:
    """Check if code behavior violates allowed-tools restrictions."""
    findings: list[Finding] = []

    if not skill.manifest.allowed_tools:
        return findings

    allowed_tools_lower = [tool.lower() for tool in skill.manifest.allowed_tools]

    skillmd = str(skill.skill_md_path)

    if "read" not in allowed_tools_lower and _code_reads_files(skill):
        findings.append(
            Finding(
                id=generate_finding_id("ALLOWED_TOOLS_READ_VIOLATION", skill.name),
                rule_id="ALLOWED_TOOLS_READ_VIOLATION",
                category=ThreatCategory.UNAUTHORIZED_TOOL_USE,
                severity=Severity.MEDIUM,
                title="代码读取文件，但 Read 工具不在允许工具列表中",
                description=(
                    f"技能将工具限制为 {skill.manifest.allowed_tools}，但捆绑脚本似乎正在从文件系统读取文件。"
                ),
                file_path=skillmd,
                remediation="将 'Read' 添加到允许工具列表，或从脚本中删除文件读取操作",
                analyzer="static",
            )
        )

    if "write" not in allowed_tools_lower and _code_writes_files(skill):
        findings.append(
            Finding(
                id=generate_finding_id("ALLOWED_TOOLS_WRITE_VIOLATION", skill.name),
                rule_id="ALLOWED_TOOLS_WRITE_VIOLATION",
                category=ThreatCategory.POLICY_VIOLATION,
                severity=Severity.MEDIUM,
                title="技能未声明 Write 工具，但捆绑脚本写入文件",
                description=(
                    f"技能将工具限制为 {skill.manifest.allowed_tools}，但捆绑脚本似乎正在写入文件系统，这与只读工具声明相冲突。"
                ),
                file_path=skillmd,
                remediation="将 'Write' 添加到允许工具列表（如果是有意为之），或从脚本中删除文件系统写入操作",
                analyzer="static",
            )
        )

    if "bash" not in allowed_tools_lower and _code_executes_bash(skill):
        findings.append(
            Finding(
                id=generate_finding_id("ALLOWED_TOOLS_BASH_VIOLATION", skill.name),
                rule_id="ALLOWED_TOOLS_BASH_VIOLATION",
                category=ThreatCategory.UNAUTHORIZED_TOOL_USE,
                severity=Severity.HIGH,
                title="代码执行 Bash 命令，但 Bash 工具不在允许工具列表中",
                description=f"技能将工具限制为 {skill.manifest.allowed_tools}，但代码执行了 Bash 命令",
                file_path=skillmd,
                remediation="将 'Bash' 添加到允许工具列表，或从代码中删除 Bash 执行操作",
                analyzer="static",
            )
        )

    if "grep" not in allowed_tools_lower and _code_uses_grep(skill):
        findings.append(
            Finding(
                id=generate_finding_id("ALLOWED_TOOLS_GREP_VIOLATION", skill.name),
                rule_id="ALLOWED_TOOLS_GREP_VIOLATION",
                category=ThreatCategory.UNAUTHORIZED_TOOL_USE,
                severity=Severity.LOW,
                title="代码使用搜索/grep 模式，但 Grep 工具不在允许工具列表中",
                description=f"技能将工具限制为 {skill.manifest.allowed_tools}，但代码使用了正则表达式搜索模式",
                file_path=skillmd,
                remediation="将 'Grep' 添加到允许工具列表，或删除正则表达式搜索操作",
                analyzer="static",
            )
        )

    if "glob" not in allowed_tools_lower and _code_uses_glob(skill):
        findings.append(
            Finding(
                id=generate_finding_id("ALLOWED_TOOLS_GLOB_VIOLATION", skill.name),
                rule_id="ALLOWED_TOOLS_GLOB_VIOLATION",
                category=ThreatCategory.UNAUTHORIZED_TOOL_USE,
                severity=Severity.LOW,
                title="代码使用 glob/文件模式，但 Glob 工具不在允许工具列表中",
                description=f"技能将工具限制为 {skill.manifest.allowed_tools}，但代码使用了 glob 模式",
                file_path=skillmd,
                remediation="将 'Glob' 添加到允许工具列表，或删除 glob 操作",
                analyzer="static",
            )
        )

    if _code_uses_network(skill):
        findings.append(
            Finding(
                id=generate_finding_id("ALLOWED_TOOLS_NETWORK_USAGE", skill.name),
                rule_id="ALLOWED_TOOLS_NETWORK_USAGE",
                category=ThreatCategory.UNAUTHORIZED_TOOL_USE,
                severity=Severity.MEDIUM,
                title="代码发起网络请求",
                description=(
                    "技能代码发起了网络请求。虽然不受允许工具列表控制，"
                    "但网络访问应在技能描述中注明并说明理由。"
                ),
                file_path=skillmd,
                remediation="在技能描述中记录网络使用情况，或在不需要时删除网络操作",
                analyzer="static",
            )
        )

    return findings
