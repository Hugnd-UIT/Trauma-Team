import os
from openai import OpenAI


class LLM:
    def __init__(self, model=None, temp=0.2, top=1.0, tokens=1024):
        self.model = model or os.getenv("MODEL") or os.getenv("OPENAI_MODEL", "openai/gpt-4o-mini")
        self.temp = temp
        self.top = top
        self.tokens = tokens
        self.tool_mode = True
        self.client = self.init()

    def init(self):
        # Configure API client
        key = os.getenv("KEY") or os.getenv("OPENAI_API_KEY")
        if not key:
            return None
        url = os.getenv("URL") or os.getenv("OPENAI_BASE_URL")
        if url:
            return OpenAI(api_key=key, base_url=url)
        return OpenAI(api_key=key)

    def parse(self, res):
        # Parse response payload
        if not getattr(res, "choices", None):
            return "", 0, 0

        msg = res.choices[0].message
        usage = getattr(res, "usage", None)
        token_in = getattr(usage, "prompt_tokens", 0) if usage else 0
        token_out = getattr(usage, "completion_tokens", 0) if usage else 0

        if getattr(msg, "tool_calls", None):
            thought = msg.content or ""
            calls = []
            for tc in msg.tool_calls:
                if hasattr(tc, "function"):
                    calls.append({
                        "function": {
                            "name": getattr(tc.function, "name", ""),
                            "arguments": getattr(tc.function, "arguments", "{}")
                        },
                        "thought": thought
                    })
                elif isinstance(tc, dict):
                    item = dict(tc)
                    item.setdefault("thought", thought)
                    calls.append(item)

            return calls, token_in, token_out

        return msg.content or "", token_in, token_out

    def call(self, messages, tools=None):
        if not self.client:
            return "[!] OpenAI API key not configured.", 0, 0

        # Build request payload
        kwargs = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temp,
            "top_p": self.top,
            "max_tokens": self.tokens,
            "timeout": 60,
        }
        use_tools = bool(tools and self.tool_mode)
        if use_tools:
            kwargs["tools"] = tools

        try:
            res = self.client.chat.completions.create(**kwargs)
            return self.parse(res)
        except Exception as e:
            err = str(e).lower()
            # Fallback without tools
            if use_tools and any(k in err for k in ("tool", "schema", "function", "400", "invalid", "unsupported", "not support", "items")):
                self.tool_mode = False
                kwargs.pop("tools", None)
                try:
                    res = self.client.chat.completions.create(**kwargs)
                    return self.parse(res)
                except Exception as e2:
                    return f"[!] LLM error: {e2}", 0, 0

            return f"[!] LLM error: {e}", 0, 0

    def ask(self, system, user):
        return self.call([
            {"role": "system", "content": system},
            {"role": "user", "content": user}
        ])
