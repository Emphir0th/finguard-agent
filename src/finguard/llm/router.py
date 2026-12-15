"""Hybrid LLM Router enforcing Data-Stay-Local Lock and Qwen3 non-thinking handling."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from openai import OpenAI

from finguard.config import Settings
from finguard.schemas import ClearanceLevel

logger = logging.getLogger(__name__)

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", flags=re.IGNORECASE | re.DOTALL)
_UNCLOSED_THINK_RE = re.compile(r"<think>.*$", flags=re.IGNORECASE | re.DOTALL)
_STRAY_CLOSE_THINK_RE = re.compile(r"</think>", flags=re.IGNORECASE)

RouteType = Literal["auto", "local", "cloud"]


@dataclass
class LLMResult:
    """Structured output returned by HybridLLMRouter.generate."""

    content: str
    llm_route_requested: str
    llm_route_used: str
    local_locked: bool
    lock_reason: str | None
    cloud_invoked: bool
    prompt_tokens: int = 0
    completion_tokens: int = 0


def strip_thinking_tags(text: str) -> str:
    """Remove <think>...</think> blocks and any unclosed <think> tail from model output."""
    if not text:
        return ""
    cleaned = _THINK_BLOCK_RE.sub("", text)
    cleaned = _UNCLOSED_THINK_RE.sub("", cleaned)
    cleaned = _STRAY_CLOSE_THINK_RE.sub("", cleaned)
    return cleaned.strip()


class HybridLLMRouter:
    """Routes LLM calls across local Ollama, OpenAI-compatible Cloud, or deterministic Mock."""

    def __init__(
        self,
        settings: Settings,
        local_client: Any | None = None,
        cloud_client: Any | None = None,
    ) -> None:
        self.settings = settings
        self._local_client = local_client
        self._cloud_client = cloud_client

    def _has_cloud_config(self) -> bool:
        return bool(
            self.settings.CLOUD_LLM_BASE_URL.strip()
            and self.settings.CLOUD_LLM_API_KEY.strip()
            and self.settings.CLOUD_LLM_MODEL.strip()
        )

    def _get_local_client(self) -> Any:
        if self._local_client is None:
            host = (urlparse(self.settings.OLLAMA_BASE_URL).hostname or "").lower()
            trust_env = host not in {"localhost", "127.0.0.1", "::1"}
            self._local_client = OpenAI(
                base_url=self.settings.OLLAMA_BASE_URL,
                api_key="ollama",
                timeout=self.settings.LLM_TIMEOUT_SECONDS,
                http_client=httpx.Client(
                    timeout=self.settings.LLM_TIMEOUT_SECONDS,
                    trust_env=trust_env,
                ),
            )
        return self._local_client

    def _get_cloud_client(self) -> Any | None:
        if self._cloud_client is not None:
            return self._cloud_client
        if not self._has_cloud_config():
            return None
        self._cloud_client = OpenAI(
            base_url=self.settings.CLOUD_LLM_BASE_URL.strip(),
            api_key=self.settings.CLOUD_LLM_API_KEY.strip(),
            timeout=self.settings.LLM_TIMEOUT_SECONDS,
        )
        return self._cloud_client

    @staticmethod
    def compute_local_lock(
        *,
        pii_detected: bool = False,
        max_doc_level: int = 0,
    ) -> tuple[bool, str | None]:
        """Determine whether the Data-Stay-Local Lock must be enforced."""
        reasons: list[str] = []
        if pii_detected:
            reasons.append("PII detected")
        if int(max_doc_level) >= int(ClearanceLevel.CONFIDENTIAL):
            reasons.append("Confidential/Secret document (L3/L4)")
        if not reasons:
            return False, None
        return True, "; ".join(reasons)

    @staticmethod
    def _prepare_local_messages(messages: list[dict[str, str]]) -> list[dict[str, str]]:
        """Ensure /no_think directive is present in system prompt for Qwen3 models."""
        prepared = [dict(msg) for msg in messages]
        if prepared and prepared[0].get("role") == "system":
            sys_content = prepared[0].get("content", "")
            if "/no_think" not in sys_content:
                prepared[0]["content"] = f"/no_think\n{sys_content}".strip()
        else:
            prepared.insert(0, {"role": "system", "content": "/no_think"})
        return prepared

    @staticmethod
    def _extract_usage(response: Any) -> tuple[int, int]:
        usage = getattr(response, "usage", None)
        if usage is None:
            return 0, 0
        prompt_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
        completion_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
        return prompt_tokens, completion_tokens

    @staticmethod
    def _extract_content(response: Any) -> str:
        choices = getattr(response, "choices", None) or []
        if not choices:
            return ""
        message = getattr(choices[0], "message", None)
        if message is None:
            return ""
        return str(getattr(message, "content", "") or "")

    @staticmethod
    def _build_mock_response(messages: list[dict[str, str]], route_label: str) -> tuple[str, int, int]:
        user_text = ""
        for msg in reversed(messages):
            if msg.get("role") == "user":
                user_text = msg.get("content", "").strip()
                break
        preview = user_text[:160]
        content = (
            f"[{route_label}] 基于已授权合规上下文完成分析。"
            f"请求摘要：{preview}"
        )
        prompt_tokens = max(12, sum(len(m.get("content", "")) for m in messages) // 4)
        completion_tokens = max(16, len(content) // 3)
        return content, prompt_tokens, completion_tokens

    def _call_local(
        self,
        *,
        messages: list[dict[str, str]],
        requested_route: str,
        local_locked: bool,
        lock_reason: str | None,
        temperature: float,
        max_tokens: int,
    ) -> LLMResult:
        if self.settings.USE_MOCK_LLM and self._local_client is None:
            content, p_tok, c_tok = self._build_mock_response(messages, "local_mock")
            return LLMResult(
                content=content,
                llm_route_requested=requested_route,
                llm_route_used="local_mock",
                local_locked=local_locked,
                lock_reason=lock_reason,
                cloud_invoked=False,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
            )

        client = self._get_local_client()
        local_messages = self._prepare_local_messages(messages)
        effective_max_tokens = max(int(max_tokens), 1024)
        total_prompt_tokens = 0
        total_completion_tokens = 0
        attempts = max(1, self.settings.LLM_MAX_RETRIES + 1)

        last_error: Exception | None = None
        for attempt in range(attempts):
            try:
                try:
                    response = client.chat.completions.create(
                        model=self.settings.LOCAL_LLM_MODEL,
                        messages=local_messages,
                        temperature=temperature,
                        max_tokens=effective_max_tokens,
                        extra_body={"think": False},
                    )
                except TypeError:
                    response = client.chat.completions.create(
                        model=self.settings.LOCAL_LLM_MODEL,
                        messages=local_messages,
                        temperature=temperature,
                        max_tokens=effective_max_tokens,
                    )
                except Exception as exc:
                    err_msg = str(exc).lower()
                    if "extra_body" in err_msg or "think" in err_msg or "unknown field" in err_msg:
                        response = client.chat.completions.create(
                            model=self.settings.LOCAL_LLM_MODEL,
                            messages=local_messages,
                            temperature=temperature,
                            max_tokens=effective_max_tokens,
                        )
                    else:
                        raise

                p_tok, c_tok = self._extract_usage(response)
                total_prompt_tokens += p_tok
                total_completion_tokens += c_tok
                cleaned = strip_thinking_tags(self._extract_content(response))
                if cleaned:
                    return LLMResult(
                        content=cleaned,
                        llm_route_requested=requested_route,
                        llm_route_used="local",
                        local_locked=local_locked,
                        lock_reason=lock_reason,
                        cloud_invoked=False,
                        prompt_tokens=total_prompt_tokens,
                        completion_tokens=total_completion_tokens,
                    )
                # Empty after stripping <think>; escalate tokens / reinforce directive on retry
                effective_max_tokens = max(effective_max_tokens, 2048)
                local_messages = [
                    *local_messages,
                    {
                        "role": "system",
                        "content": "/no_think Please provide the final concise answer directly without <think> tags.",
                    },
                ]
            except Exception as exc:
                last_error = exc
                logger.warning(
                    "Local LLM attempt %d/%d failed: %s", attempt + 1, attempts, exc
                )

        fallback_reason = (
            f"Local LLM unavailable ({last_error})"
            if last_error is not None
            else "Local LLM returned empty output after <think> stripping"
        )
        logger.warning("Using local_fallback: %s", fallback_reason)
        content, p_tok, c_tok = self._build_mock_response(messages, "local_fallback")
        return LLMResult(
            content=f"{content}（降级原因：{fallback_reason}）",
            llm_route_requested=requested_route,
            llm_route_used="local_fallback",
            local_locked=local_locked,
            lock_reason=lock_reason,
            cloud_invoked=False,
            prompt_tokens=total_prompt_tokens or p_tok,
            completion_tokens=total_completion_tokens or c_tok,
        )

    def _call_cloud(
        self,
        *,
        messages: list[dict[str, str]],
        requested_route: str,
        temperature: float,
        max_tokens: int,
    ) -> LLMResult:
        # In mock mode without an injected cloud client, or when cloud credentials are unconfigured,
        # return a deterministic cloud_mock response cleanly without crashing.
        if (self.settings.USE_MOCK_LLM and self._cloud_client is None) or (
            self._cloud_client is None and not self._has_cloud_config()
        ):
            content, p_tok, c_tok = self._build_mock_response(messages, "cloud_mock")
            return LLMResult(
                content=content,
                llm_route_requested=requested_route,
                llm_route_used="cloud_mock",
                local_locked=False,
                lock_reason=None,
                cloud_invoked=False,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
            )

        client = self._get_cloud_client()
        if client is None:
            content, p_tok, c_tok = self._build_mock_response(messages, "cloud_mock")
            return LLMResult(
                content=content,
                llm_route_requested=requested_route,
                llm_route_used="cloud_mock",
                local_locked=False,
                lock_reason=None,
                cloud_invoked=False,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
            )

        cloud_model = self.settings.CLOUD_LLM_MODEL.strip() or "gpt-4o-mini"
        effective_max_tokens = max(int(max_tokens), 1024)
        try:
            response = client.chat.completions.create(
                model=cloud_model,
                messages=messages,
                temperature=temperature,
                max_tokens=effective_max_tokens,
            )
            p_tok, c_tok = self._extract_usage(response)
            cleaned = strip_thinking_tags(self._extract_content(response))
            if not cleaned:
                cleaned = "[cloud] Empty response received from cloud model."
            return LLMResult(
                content=cleaned,
                llm_route_requested=requested_route,
                llm_route_used="cloud",
                local_locked=False,
                lock_reason=None,
                cloud_invoked=True,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
            )
        except Exception as exc:
            logger.warning("Cloud LLM failed (%s); falling back cleanly", exc)
            if not self.settings.USE_MOCK_LLM:
                return self._call_local(
                    messages=messages,
                    requested_route=requested_route,
                    local_locked=False,
                    lock_reason=None,
                    temperature=temperature,
                    max_tokens=effective_max_tokens,
                )
            content, p_tok, c_tok = self._build_mock_response(messages, "cloud_mock")
            return LLMResult(
                content=content,
                llm_route_requested=requested_route,
                llm_route_used="cloud_mock",
                local_locked=False,
                lock_reason=None,
                cloud_invoked=False,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
            )

    def generate(
        self,
        *,
        messages: list[dict[str, str]],
        requested_route: RouteType = "auto",
        pii_detected: bool = False,
        max_doc_level: int = 0,
        temperature: float = 0.2,
        max_tokens: int = 1024,
    ) -> LLMResult:
        """Route LLM generation with mandatory Data-Stay-Local Lock enforcement."""
        if requested_route not in ("auto", "local", "cloud"):
            raise ValueError(f"Unsupported llm_route: {requested_route!r}")

        local_locked, lock_reason = self.compute_local_lock(
            pii_detected=pii_detected,
            max_doc_level=max_doc_level,
        )

        # Invariant: Cloud client MUST NEVER be invoked when local_locked=True.
        if local_locked or requested_route in ("auto", "local"):
            return self._call_local(
                messages=messages,
                requested_route=requested_route,
                local_locked=local_locked,
                lock_reason=lock_reason,
                temperature=temperature,
                max_tokens=max_tokens,
            )

        return self._call_cloud(
            messages=messages,
            requested_route=requested_route,
            temperature=temperature,
            max_tokens=max_tokens,
        )
