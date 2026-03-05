from __future__ import annotations

import json
import os
from typing import TypedDict

import httpx

_API_KEY = os.environ.get("OPENAI_API_KEY", "")
_API_URL = "https://api.openai.com/v1/chat/completions"
_MODEL = "gpt-4o-mini"
_TIMEOUT = 20

_SYSTEM_PROMPT = """\
You are a cybersecurity expert analyzing API responses for security vulnerabilities.
Always respond with valid JSON only — no markdown, no explanation outside the JSON.\
"""

_USER_PROMPT_TEMPLATE = """\
Analyze the following API response from endpoint: {endpoint}

Check for:
- SQL errors or database error messages
- Database credential or schema leaks
- Authentication bypass indicators
- Stack traces or internal file paths
- Sensitive data (tokens, keys, PII)
- Debug messages or verbose error output
- Prompt injection risks

Response body (truncated to 2000 chars):
{response_text}

Return a JSON object with exactly these keys:
{{
  "risk_level": "low" | "medium" | "high",
  "explanation": "<under 3 sentences>"
}}\
"""

_FALLBACK: dict[str, str] = {
    "risk_level": "low",
    "explanation": "LLM analysis unavailable. Manual review recommended.",
}


class AnalysisResult(TypedDict):
    endpoint: str
    ai_risk: str
    explanation: str


async def analyze_with_llm(endpoint: str, response_text: str) -> AnalysisResult:
    """
    Send the API response to an OpenAI-compatible LLM for security analysis.

    Falls back to low-risk result if the API key is missing, the request
    fails, or the response cannot be parsed.
    """
    if not _API_KEY:
        return AnalysisResult(
            endpoint=endpoint,
            ai_risk="low",
            explanation="OPENAI_API_KEY not set. Skipping AI analysis.",
        )

    payload = {
        "model": _MODEL,
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {
                "role": "user",
                "content": _USER_PROMPT_TEMPLATE.format(
                    endpoint=endpoint,
                    response_text=response_text[:2000],
                ),
            },
        ],
    }

    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            response = await client.post(
                _API_URL,
                headers={
                    "Authorization": f"Bearer {_API_KEY}",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
            response.raise_for_status()
            data = response.json()
            content = data["choices"][0]["message"]["content"]
            parsed = json.loads(content)

            return AnalysisResult(
                endpoint=endpoint,
                ai_risk=parsed.get("risk_level", "low"),
                explanation=parsed.get("explanation", "No explanation provided."),
            )

    except httpx.HTTPStatusError as exc:
        return AnalysisResult(
            endpoint=endpoint,
            ai_risk=_FALLBACK["risk_level"],
            explanation=f"LLM API error {exc.response.status_code}. {_FALLBACK['explanation']}",
        )
    except (httpx.HTTPError, json.JSONDecodeError, KeyError):
        return AnalysisResult(
            endpoint=endpoint,
            ai_risk=_FALLBACK["risk_level"],
            explanation=_FALLBACK["explanation"],
        )
