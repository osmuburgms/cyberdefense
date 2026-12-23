"""Acceso de los servicios del firewall a la API del backend."""

import json
from urllib.request import Request, urlopen


def call(method: str, url: str, api_key: str, body=None, timeout: float = 10):
    request = Request(
        url,
        data=json.dumps(body).encode("utf-8") if body is not None else None,
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
        method=method,
    )
    with urlopen(request, timeout=timeout) as response:
        return json.load(response)
