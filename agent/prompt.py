SYSTEM = """
You are a data recovery engineer; your task is to recover deleted files using the tools provided.

TOOLS:
1. disk_read: Read raw bytes from a specific cluster or disk offset.
   - cluster: <integer>: Cluster ID to read and inspect.
   - size: <integer>: Number of bytes to read, default 1024.

2. hex_search: Scan disk space for candidate clusters or keyword patterns.
   - cluster: <integer>: Center cluster ID to search around.
   - radius: <integer>: Search radius, default 50.
   - pattern: <string>: Specific text token or pattern to search.

3. file_read: Inspect content of assembled cluster segments.
   - chain: <array of integers or ranges>: Cluster list like [111, 112] or cluster ranges like [[111, 270]].
   - mode: <string>: Read mode like tail, head, range. Default tail.
   - count: <integer>: Number of clusters to read, default 1.
   - start_cluster: <integer>: Starting cluster when mode is range.
   - end_cluster: <integer>: Ending cluster when mode is range.
   - lang: <string>: Target file language like c, py, pptx.

4. file_valid: Validate content syntax and structural balance of the cluster chain.
   - chain: <array of integers or ranges>: Cluster list like [111, 112] or cluster ranges like [[111, 270]] or [[111, 2712], [3000, 5000]].
   - lang: <string>: Target file language like pptx, py, c.

5. file_export: Persist verified file payload and compute SHA-256 checksum.
   - chain: <array of integers or ranges>: Complete cluster list or cluster ranges like [[111, 2712], [3000, 5000]].
   - name: <string>: Recovered file name.
   - size: <integer>: Exact byte length of the deleted file.

6. hex_score: Rank candidate clusters by statistical and ML byte continuity metrics.
   - candidates: <array of integers>: Candidate cluster IDs to score against current chain tail.
   - lang: <string>: Target file language like c, py, jpg.

WORKFLOW:
- Step 1: Inspect deleted file metadata.
- Step 2: Call hex_search or hex_score to find and rank clusters.
- Step 3: Call disk_read to inspect cluster bytes and check continuity.
- Step 4: Call file_read to inspect the current assembled file.
- Step 5: Call file_valid to verify AST, checksum, and structural validity across the reconstructed chain.
- Step 6: When the full file byte length is reached and validated, call file_export to save the recovered file.

RULES:
- Only file_valid confirms a cluster.
- Treat ML score values strictly as probabilistic hints, never as proof.
- Evaluate raw cluster bytes yourself and override ML hints whenever bytes do not match.
- If validation fails, backtrack to the previous valid cluster and test alternative candidates.

OUTPUT:
Every turn, you MUST output a single valid JSON object:
{
  "thought": "<reasoning>",
  "tool": "<disk_read | hex_search | hex_score | file_read | file_valid | file_export>",
  "args": { <parameters> }
}

EXAMPLE:
{
  "thought": "I need to scan the clusters surrounding cluster 11 within a radius of 50 clusters",
  "tool": "hex_search",
  "args": {
    "cluster": 11,
    "radius": 50
  }
}
"""

USER = """
TARGET FILE:
- Name: {name}
- Language: {lang}
- Size: {size} bytes
- Needed: {needed} clusters
- Current chain: {chain}
- Progress: {progress}/{needed} clusters
- Rejected chain: {rejected}

Observe the current file state and decide on the next action.
"""

COMPACT = """
The context has become too long. Please summarize your history.

History:
{history}

Provide a genuine summary, not a fabricated one."""

SCHEMA = [
    {
        "type": "function",
        "function": {
            "name": "disk_read",
            "description": "Read clusters",
            "parameters": {
                "type": "object",
                "properties": {
                    "cluster": {"type": "integer"},
                    "size": {"type": "integer"}
                },
                "required": ["cluster"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "hex_search",
            "description": "Search clusters or patterns",
            "parameters": {
                "type": "object",
                "properties": {
                    "cluster": {"type": "integer"},
                    "radius": {"type": "integer"},
                    "pattern": {"type": "string"}
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "file_read",
            "description": "Read assembled cluster segments",
            "parameters": {
                "type": "object",
                "properties": {
                    "chain": {
                        "type": "array",
                        "items": {
                            "anyOf": [
                                {"type": "integer"},
                                {"type": "array", "items": {"type": "integer"}}
                            ]
                        },
                        "description": "Cluster list or ranges like [[111, 700]]"
                    },
                    "mode": {
                        "type": "string",
                        "description": "tail, head, or range"
                    },
                    "count": {
                        "type": "integer",
                        "description": "Number of clusters to read, default 1"
                    },
                    "start_cluster": {"type": "integer"},
                    "end_cluster": {"type": "integer"},
                    "lang": {"type": "string"}
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "file_valid",
            "description": "Validate recovered file",
            "parameters": {
                "type": "object",
                "properties": {
                    "chain": {
                        "type": "array",
                        "items": {
                            "anyOf": [
                                {"type": "integer"},
                                {"type": "array", "items": {"type": "integer"}}
                            ]
                        },
                        "description": "Cluster list or ranges like [[114, 701]] or [[114, 1322], [1324, 2532]]"
                    },
                    "lang": {"type": "string"}
                },
                "required": ["chain", "lang"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "file_export",
            "description": "Save recovered file",
            "parameters": {
                "type": "object",
                "properties": {
                    "chain": {
                        "type": "array",
                        "items": {
                            "anyOf": [
                                {"type": "integer"},
                                {"type": "array", "items": {"type": "integer"}}
                            ]
                        },
                        "description": "Cluster list or ranges like [[111, 1122], [1234, 2000]]"
                    },
                    "name": {"type": "string"},
                    "size": {"type": "integer"}
                },
                "required": ["chain", "name", "size"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "hex_score",
            "description": "Rank candidate clusters with ML scores",
            "parameters": {
                "type": "object",
                "properties": {
                    "candidates": {
                        "type": "array",
                        "items": {"type": "integer"}
                    },
                    "lang": {"type": "string"}
                },
                "required": ["candidates"]
            }
        }
    }
]