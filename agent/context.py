from . import prompt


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
