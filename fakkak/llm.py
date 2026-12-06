"""Pluggable LLM backends (all optional; Fakkak runs fully without any of them).

Choose with FAKKAK_LLM, e.g.
    FAKKAK_LLM=gemini:gemini-3.5-flash   (needs GEMINI_API_KEY, free tier works)
    FAKKAK_LLM=ollama:qwen2.5-coder:7b   (local Ollama at OLLAMA_HOST or localhost:11434)
    FAKKAK_LLM=litellm:<any litellm model string>   (if `pip install litellm`)
    FAKKAK_LLM=openai:<model>            (any OpenAI-compatible server; OPENAI_BASE_URL + OPENAI_API_KEY)
Only the standard library is used for HTTP, so there are no hard dependencies.
"""
from __future__ import annotations

import json
import os
import urllib.request


class LLMUnavailable(Exception):
    pass


def _post(url: str, payload: dict, headers: dict | None = None, timeout: int = 120,
          retries: int = 4) -> dict:
    """POST with exponential backoff on rate limits / overload (free tiers hit these)."""
    import time
    import urllib.error
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 502, 503, 504) or attempt == retries:
                raise
            wait = float(e.headers.get("Retry-After") or 0) or min(60, 5 * 2 ** attempt)
            time.sleep(wait)


def complete(prompt: str, spec: str | None = None) -> str:
    spec = spec or os.environ.get("FAKKAK_LLM")
    if not spec:
        raise LLMUnavailable("set FAKKAK_LLM to enable the LLM seeker")
    provider, _, model = spec.partition(":")
    if provider == "gemini":
        key = os.environ.get("GEMINI_API_KEY")
        if not key:
            raise LLMUnavailable("GEMINI_API_KEY missing")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        r = _post(url, {"contents": [{"parts": [{"text": prompt}]}],
                        "generationConfig": {"temperature": 0.2}}, {"x-goog-api-key": key})
        return r["candidates"][0]["content"]["parts"][0]["text"]
    if provider == "ollama":
        host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
        r = _post(f"{host}/api/generate", {"model": model, "prompt": prompt, "stream": False,
                                            "options": {"temperature": 0.2}})
        return r["response"]
    if provider == "openai":
        base = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")
        r = _post(f"{base}/chat/completions",
                  {"model": model, "temperature": 0.2, "messages": [{"role": "user", "content": prompt}]},
                  {"Authorization": f"Bearer {os.environ.get('OPENAI_API_KEY', '')}"})
        return r["choices"][0]["message"]["content"]
    if provider == "litellm":
        try:
            import litellm  # type: ignore
        except ImportError as e:
            raise LLMUnavailable("pip install litellm") from e
        r = litellm.completion(model=model, messages=[{"role": "user", "content": prompt}], temperature=0.2)
        return r.choices[0].message.content
    raise LLMUnavailable(f"unknown provider {provider}")
