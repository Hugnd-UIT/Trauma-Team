import os
import time
import random
from openai import OpenAI


class LLM:
    def __init__(self, model=None, temp=0.2, top=1.0, tokens=1024):
        self.model = model or os.getenv("MODEL") or os.getenv("OPENAI_MODEL", "openai/gpt-4o-mini")
        self.temp = temp
        self.top = top
        self.tokens = tokens
        self.supports_tools = True
        self.client = self.init()

    def init(self):
        key = os.getenv("KEY") or os.getenv("OPENAI_API_KEY")
        if not key:
            return None
        url = os.getenv("URL") or os.getenv("OPENAI_BASE_URL")
        if url:
            return OpenAI(api_key=key, base_url=url)
        return OpenAI(api_key=key)

    def _parse_response(self, res):
        if not getattr(res, "choices", None):
            return "", 0, 0

        choice = res.choices[0].message
        tin = getattr(res.usage, "prompt_tokens", 0) if hasattr(res, "usage") and res.usage else 0
        tout = getattr(res.usage, "completion_tokens", 0) if hasattr(res, "usage") and res.usage else 0

        if getattr(choice, "tool_calls", None):
            thought_text = choice.content or ""
            calls = []
            for tc in choice.tool_calls:
                if hasattr(tc, "function"):
                    calls.append({
                        "function": {
                            "name": getattr(tc.function, "name", ""),
                            "arguments": getattr(tc.function, "arguments", "{}")
                        },
                        "thought": thought_text
                    })
                elif isinstance(tc, dict):
                    item = dict(tc)
                    item.setdefault("thought", thought_text)
                    calls.append(item)
            return calls, tin, tout

        return choice.content or "", tin, tout

    def call(self, messages, tools=None):
        if not self.client:
            return "[!] OpenAI API key not configured.", 0, 0
        kwargs = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temp,
            "top_p": self.top,
            "max_tokens": self.tokens,
            "timeout": 60,
        }
        use_tools = bool(tools and self.supports_tools)
        if use_tools:
            kwargs["tools"] = tools

        try:
            res = self.client.chat.completions.create(**kwargs)
            return self._parse_response(res)
        except Exception as e:
            err_msg = str(e).lower()
            if use_tools and any(k in err_msg for k in ("tool", "schema", "function", "400", "invalid", "unsupported", "not support", "items")):
                self.supports_tools = False
                kwargs.pop("tools", None)
                try:
                    res = self.client.chat.completions.create(**kwargs)
                    return self._parse_response(res)
                except Exception as e2:
                    return f"[!] LLM error: {e2}", 0, 0
            return f"[!] LLM error: {e}", 0, 0

    def ask(self, system, user):
        msg = [
            {"role": "system", "content": system},
            {"role": "user", "content": user}
        ]
        return self.call(msg)
