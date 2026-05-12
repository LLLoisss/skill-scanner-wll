# Copyright 2026 Cisco Systems, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""
Centralized analyzer construction.

Every entry point (CLI, API, pre-commit hook, eval runner, SkillScanner
fallback) **must** build analyzers through the helpers in this module so that:

* All core analyzers receive the active ``ScanPolicy``.
* The ``policy.analyzers.*`` toggles are respected everywhere.
* Adding or removing a core analyzer only requires a change here.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

from .analyzers.base import BaseAnalyzer
from .analyzers.bytecode_analyzer import BytecodeAnalyzer
from .analyzers.pipeline_analyzer import PipelineAnalyzer
from .analyzers.static import StaticAnalyzer
from .scan_policy import ScanPolicy

logger = logging.getLogger(__name__)


def build_core_analyzers(
    policy: ScanPolicy,
    *,
    custom_yara_rules_path: str | Path | None = None,
    extra_rules_dirs: list[Path] | None = None,
) -> list[BaseAnalyzer]:
    """Build the three core analyzers, respecting ``policy.analyzers`` toggles.

    This is the **single source of truth** for which core analyzers exist
    and how they are configured.  ``SkillScanner.__init__``, the CLI, the
    API router, the pre-commit hook, and the eval runner all delegate here.

    Args:
        policy: The active scan policy.
        custom_yara_rules_path: Optional path to a directory of custom YARA
            rule files (``.yara``).  Forwarded to :class:`StaticAnalyzer`.
        extra_rules_dirs: Additional signature rule directories from
            community/external packs (e.g. ATR).

    Returns:
        A list of core analyzer instances with *policy* attached.
    """
    logger.info(
        "build_core_analyzers: 开始构建核心分析器 | policy=%s | custom_yara_rules_path=%s | extra_rules_dirs=%s",
        policy,
        custom_yara_rules_path,
        extra_rules_dirs,
    )
    analyzers: list[BaseAnalyzer] = []

    if policy.analyzers.static:
        logger.info(
            "build_core_analyzers: 启用 StaticAnalyzer | custom_yara_rules_path=%s | extra_rules_dirs=%s",
            custom_yara_rules_path,
            extra_rules_dirs,
        )
        analyzers.append(
            StaticAnalyzer(
                custom_yara_rules_path=custom_yara_rules_path,
                policy=policy,
                extra_rules_dirs=extra_rules_dirs,
            )
        )
    else:
        logger.info("build_core_analyzers: StaticAnalyzer 已被 policy 禁用，跳过")

    if policy.analyzers.bytecode:
        logger.info("build_core_analyzers: 启用 BytecodeAnalyzer")
        analyzers.append(BytecodeAnalyzer(policy=policy))
    else:
        logger.info("build_core_analyzers: BytecodeAnalyzer 已被 policy 禁用，跳过")

    if policy.analyzers.pipeline:
        logger.info("build_core_analyzers: 启用 PipelineAnalyzer")
        analyzers.append(PipelineAnalyzer(policy=policy))
    else:
        logger.info("build_core_analyzers: PipelineAnalyzer 已被 policy 禁用，跳过")

    logger.info(
        "build_core_analyzers: 核心分析器构建完成，共 %d 个: %s",
        len(analyzers),
        [a.get_name() for a in analyzers],
    )
    return analyzers


def build_analyzers(
    policy: ScanPolicy,
    *,
    custom_yara_rules_path: str | Path | None = None,
    extra_rules_dirs: list[Path] | None = None,
    use_behavioral: bool = False,
    use_llm: bool = False,
    llm_model: str | None = None,
    llm_api_key: str | None = None,
    llm_base_url: str | None = None,
    llm_api_version: str | None = None,
    llm_provider: str | None = None,
    use_virustotal: bool = False,
    vt_api_key: str | None = None,
    vt_upload_files: bool = False,
    use_aidefense: bool = False,
    aidefense_api_key: str | None = None,
    aidefense_api_url: str | None = None,
    use_trigger: bool = False,
    llm_consensus_runs: int = 1,
    llm_max_tokens: int | None = None,
) -> list[BaseAnalyzer]:
    """Build the full analyzer list (core + optional).

    Core analyzers are toggled by ``policy.analyzers.*``.
    Optional analyzers are toggled by explicit boolean flags.

    This function is designed to be called from the CLI, API, pre-commit
    hook, and eval scripts so that every entry point uses the exact same
    construction logic.

    Args:
        extra_rules_dirs: Additional signature rule directories from
            community/external packs (e.g. ATR).
        llm_max_tokens: Override the default ``max_tokens`` for the
            :class:`LLMAnalyzer`.  When *None* the analyzer's own
            default (8192) is used.

    Returns:
        A list of analyzer instances ready to be passed to
        :class:`SkillScanner`.
    """
    logger.info(
        "build_analyzers: 开始构建完整分析器列表 | policy=%s | use_behavioral=%s | use_llm=%s | "
        "llm_provider=%s | llm_model=%s | llm_consensus_runs=%s | use_virustotal=%s | "
        "vt_upload_files=%s | use_aidefense=%s | use_trigger=%s | llm_max_tokens=%s",
        policy,
        use_behavioral,
        use_llm,
        llm_provider,
        llm_model,
        llm_consensus_runs,
        use_virustotal,
        vt_upload_files,
        use_aidefense,
        use_trigger,
        llm_max_tokens,
    )

    logger.info("build_analyzers: 委托 build_core_analyzers 构建核心分析器")
    analyzers = build_core_analyzers(
        policy,
        custom_yara_rules_path=custom_yara_rules_path,
        extra_rules_dirs=extra_rules_dirs,
    )
    logger.info("build_analyzers: 核心分析器构建完毕，当前列表: %s", [a.get_name() for a in analyzers])

    # -- Optional analyzers (flag-driven) -----------------------------------

    if use_behavioral:
        logger.info("build_analyzers: 尝试加载 BehavioralAnalyzer")
        try:
            from .analyzers.behavioral_analyzer import BehavioralAnalyzer

            analyzers.append(BehavioralAnalyzer())
            logger.info("build_analyzers: BehavioralAnalyzer 加载成功")
        except (ImportError, ValueError, TypeError) as exc:
            logger.warning("Could not load behavioral analyzer: %s", exc)
    else:
        logger.info("build_analyzers: BehavioralAnalyzer 未启用，跳过")

    if use_llm:
        logger.info("build_analyzers: 尝试加载 LLMAnalyzer")
        try:
            from .analyzers.llm_analyzer import LLMAnalyzer

            env_model = os.getenv("SKILL_SCANNER_LLM_MODEL")
            model = llm_model or env_model
            key = llm_api_key or os.getenv("SKILL_SCANNER_LLM_API_KEY")
            base_url = llm_base_url or os.getenv("SKILL_SCANNER_LLM_BASE_URL")
            api_version = llm_api_version or os.getenv("SKILL_SCANNER_LLM_API_VERSION")
            provider = llm_provider or os.getenv("SKILL_SCANNER_LLM_PROVIDER")
            extra_kwargs: dict = {}
            effective_max_tokens = (
                llm_max_tokens if llm_max_tokens is not None else policy.llm_analysis.max_output_tokens
            )
            if effective_max_tokens is not None:
                extra_kwargs["max_tokens"] = effective_max_tokens
            logger.info(
                "build_analyzers: LLMAnalyzer 参数 | model=%s | base_url=%s | api_version=%s | "
                "effective_max_tokens=%s | 使用 provider 模式=%s",
                model,
                base_url,
                api_version,
                effective_max_tokens,
                bool(llm_provider and not llm_model and not os.getenv("SKILL_SCANNER_LLM_MODEL")),
            )
            if llm_provider and not llm_model and not os.getenv("SKILL_SCANNER_LLM_MODEL"):
                logger.info("build_analyzers: 使用 provider 模式初始化 LLMAnalyzer | provider=%s", llm_provider)
                llm = LLMAnalyzer(provider=llm_provider, policy=policy, **extra_kwargs)
            else:
                logger.info("build_analyzers: 使用 model 模式初始化 LLMAnalyzer | model=%s", model)
                llm = LLMAnalyzer(
                    model=model, api_key=key, base_url=base_url, api_version=api_version, policy=policy, **extra_kwargs
                )
            llm = LLMAnalyzer(
                model=model,
                api_key=key,
                base_url=base_url,
                api_version=api_version,
                provider=provider,
                policy=policy,
                **extra_kwargs,
            )
            if llm_consensus_runs > 1:
                llm.consensus_runs = llm_consensus_runs
                logger.info("build_analyzers: LLMAnalyzer 启用共识投票 | consensus_runs=%d", llm_consensus_runs)
            analyzers.append(llm)
            logger.info("build_analyzers: LLMAnalyzer 加载成功")
        except (ImportError, ValueError, TypeError) as exc:
            logger.warning("Could not load LLM analyzer: %s", exc)
    else:
        logger.info("build_analyzers: LLMAnalyzer 未启用，跳过")

    if use_virustotal:
        logger.info("build_analyzers: 尝试加载 VirusTotalAnalyzer | vt_upload_files=%s", vt_upload_files)
        try:
            from .analyzers.virustotal_analyzer import VirusTotalAnalyzer

            key = vt_api_key or os.getenv("VIRUSTOTAL_API_KEY")
            if not key:
                logger.warning("VirusTotal requested but no API key.  Set VIRUSTOTAL_API_KEY or pass vt_api_key")
            else:
                analyzers.append(VirusTotalAnalyzer(api_key=key, enabled=True, upload_files=vt_upload_files))
                logger.info("build_analyzers: VirusTotalAnalyzer 加载成功")
        except (ImportError, ValueError, TypeError) as exc:
            logger.warning("Could not load VirusTotal analyzer: %s", exc)
    else:
        logger.info("build_analyzers: VirusTotalAnalyzer 未启用，跳过")

    if use_aidefense:
        logger.info("build_analyzers: 尝试加载 AIDefenseAnalyzer | aidefense_api_url=%s", aidefense_api_url)
        try:
            from .analyzers.aidefense_analyzer import AIDefenseAnalyzer

            key = aidefense_api_key or os.getenv("AI_DEFENSE_API_KEY")
            url = aidefense_api_url or os.getenv("AI_DEFENSE_API_URL")
            if not key:
                logger.warning("AI Defense requested but no API key.  Set AI_DEFENSE_API_KEY or pass aidefense_api_key")
            else:
                analyzers.append(AIDefenseAnalyzer(api_key=key, api_url=url))
                logger.info("build_analyzers: AIDefenseAnalyzer 加载成功 | api_url=%s", url)
        except (ImportError, ValueError, TypeError) as exc:
            logger.warning("Could not load AI Defense analyzer: %s", exc)
    else:
        logger.info("build_analyzers: AIDefenseAnalyzer 未启用，跳过")

    if use_trigger:
        logger.info("build_analyzers: 尝试加载 TriggerAnalyzer")
        try:
            from .analyzers.trigger_analyzer import TriggerAnalyzer

            analyzers.append(TriggerAnalyzer())
            logger.info("build_analyzers: TriggerAnalyzer 加载成功")
        except (ImportError, ValueError, TypeError) as exc:
            logger.warning("Could not load Trigger analyzer: %s", exc)
    else:
        logger.info("build_analyzers: TriggerAnalyzer 未启用，跳过")

    logger.info(
        "build_analyzers: 全部分析器构建完成，共 %d 个: %s",
        len(analyzers),
        [a.get_name() for a in analyzers],
    )
    return analyzers
