from . import prompt
from . import state


def trim(text, limit=1200):
    if not text:
        return ""
    raw = str(text)
    if len(raw) > limit:
        return raw[:limit] + "\n...[truncated]"
    return raw


def prune(seen):
    # Filter rejected candidates
    kept = []
    for entry in state.history:
        cid = entry.get("detail", {}).get("candidate")
        if cid and cid in seen and entry.get("result") == "reject":
            continue
        kept.append(entry)
    state.history = kept


def window(messages, turns=6):
    # Keep recent turns
    if not messages:
        return []
    sys_msgs = [m for m in messages if m.get("role") == "system"]
    chat = [m for m in messages if m.get("role") != "system"]
    keep = turns * 2
    if len(chat) > keep:
        chat = chat[-keep:]
    return sys_msgs + chat


def build(user, system=None):
    # Build initial prompt
    return [
        {"role": "system", "content": system or prompt.SYSTEM},
        {"role": "user", "content": user}
    ]
