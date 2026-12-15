import json

tree = {}
done = []
failed = []
history = []
facts = {}
token_in = 0
token_out = 0


def init(image="", fs=""):
    # Reset session state
    global tree, done, failed, history, facts, token_in, token_out
    tree = {"image": image, "fs": fs, "files": [], "done": [], "failed": []}
    done = []
    failed = []
    history = []
    facts = {}
    token_in = 0
    token_out = 0


def record(step, action, detail, result):
    # Append turn entry
    history.append({"step": step, "action": action, "detail": detail, "result": result})


def update(name, status, chain=None):
    # Update file status
    if status == "done":
        if name not in done:
            done.append(name)
        if name in failed:
            failed.remove(name)
    elif status in ("fail", "failed"):
        if name not in failed:
            failed.append(name)
        if name in done:
            done.remove(name)

    tree["done"] = done
    tree["failed"] = failed
    if chain:
        facts[name] = chain


def token(in_cnt, out_cnt):
    # Accumulate token usage
    global token_in, token_out
    token_in += in_cnt
    token_out += out_cnt


def view():
    return "\n".join([
        f"FS: {tree.get('fs', 'Unknown')} | Target: {tree.get('image', 'None')}",
        f"Done: {', '.join(done) or 'None'}",
        f"Failed: {', '.join(failed) or 'None'}",
        f"Tokens: {token_in} in / {token_out} out"
    ])


def dump():
    return json.dumps({
        "tree": tree,
        "facts": facts,
        "done": done,
        "failed": failed,
        "token_in": token_in,
        "token_out": token_out
    }, indent=2)
