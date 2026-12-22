def fmt(size):
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


def tree(items):
    # Build directory tree
    root = {"name": "/", "is_dir": True, "children": {}, "item": None}
    for item in items:
        path = item.get("path", "").strip("/")
        if not path:
            continue
        parts = path.split("/")
        cur = root
        for i, p in enumerate(parts):
            if i == len(parts) - 1:
                cur["children"][p] = {
                    "name": p,
                    "is_dir": item.get("is_dir", False),
                    "children": {},
                    "item": item
                }
            else:
                if p not in cur["children"]:
                    cur["children"][p] = {"name": p, "is_dir": True, "children": {}, "item": None}
                cur = cur["children"][p]

    return root


def render(node, prefix="", last=True):
    # Format tree lines
    lines = []
    branch = "└── " if last else "├── "
    name = node["name"]
    item = node.get("item")

    if name != "/":
        if item and not item.get("is_dir", False):
            tag = "[DELETED]" if item.get("deleted") else "[ACTIVE]"
            line = f"{prefix}{branch}{name} {tag} {fmt(item.get('size', 0))}"
        else:
            line = f"{prefix}{branch}📁 {name}/"

        lines.append(line)
        pad = prefix + ("    " if last else "│   ")
    else:
        lines.append("📁 /")
        pad = ""

    kids = list(node["children"].values())
    for i, kid in enumerate(kids):
        is_last = i == len(kids) - 1
        if name != "/" and i == 0:
            lines.append(f"{pad}│")
        lines.extend(render(kid, pad, is_last))
        if name == "/" and not is_last:
            lines.append("│")

    return lines


def show(items):
    out = "\n".join(render(tree(items)))
    print(out)
    return out
