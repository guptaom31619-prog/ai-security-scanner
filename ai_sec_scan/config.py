from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Config:
    timeout: int = 30
    user_agent: str = "ai-sec-scan/0.1.0"
    headers: dict[str, str] = field(default_factory=dict)

    def http_headers(self) -> dict[str, str]:
        return {"User-Agent": self.user_agent, **self.headers}


config = Config()
