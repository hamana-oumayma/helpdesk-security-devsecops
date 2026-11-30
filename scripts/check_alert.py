"""Analyze JSON lines from `docker compose logs --no-log-prefix web` or kubectl logs.
Only event types, timestamps, correlation ids and actor ids; no payload/secret.
"""
import json
import sys
from collections import Counter

counts = Counter()
for line in sys.stdin:
    line = line.strip()
    try:
        data = json.loads(line)
    except (ValueError, TypeError):
        continue
    if data.get("kind") == "security_event":
        event = data.get("event")
        counts[event] += 1
        print("ALERTE:", event, "request_id:", data.get("request_id"))
print("Résumé des événements:", dict(counts))
if not counts:
    sys.exit(1)
