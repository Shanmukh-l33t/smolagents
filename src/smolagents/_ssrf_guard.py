# coding=utf-8
# Copyright 2025 The HuggingFace Inc. team. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""SSRF guard that resolves and validates the exact address it connects to."""

import ipaddress
import socket
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.util import connection as urllib3_connection


class UnsafeUrlError(ValueError):
    """Raised when a URL or a resolved address is not safe to fetch."""


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _resolve_safe_address(host: str, port: int) -> str:
    try:
        addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise UnsafeUrlError(f"Could not resolve host {host!r}") from e
    if not addr_infos:
        raise UnsafeUrlError(f"Could not resolve host {host!r}")
    safe_address = None
    for _, _, _, _, sockaddr in addr_infos:
        address = sockaddr[0].split("%", 1)[0]
        ip = ipaddress.ip_address(address)
        if _is_blocked_ip(ip):
            raise UnsafeUrlError(f"Refusing to connect to {host!r}: resolved address {ip} is not public")
        if safe_address is None:
            safe_address = address
    return safe_address


def assert_safe_url(url: str) -> str:
    """Check that a URL uses http(s) and resolves only to public addresses.

    This is a pre-flight check only; the connection classes below validate and pin
    the address they actually connect to, so a second DNS answer cannot rebind it.
    """
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as e:
        raise UnsafeUrlError(f"Invalid URL {url!r}") from e
    if parsed.scheme not in ("http", "https"):
        raise UnsafeUrlError(f"Unsupported URL scheme {parsed.scheme!r}; only http and https are allowed")
    if not host:
        raise UnsafeUrlError("URL has no hostname")
    _resolve_safe_address(host, port)
    return url


class _PinnedConnectionMixin:
    def _new_conn(self):
        ip = _resolve_safe_address(self.host, self.port)
        return urllib3_connection.create_connection(
            (ip, self.port),
            self.timeout,
            source_address=self.source_address,
            socket_options=self.socket_options,
        )


class _PinnedHTTPConnection(_PinnedConnectionMixin, HTTPConnection):
    pass


class _PinnedHTTPSConnection(_PinnedConnectionMixin, HTTPSConnection):
    pass


class _PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class _PinnedIPAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": _PinnedHTTPConnectionPool,
            "https": _PinnedHTTPSConnectionPool,
        }


def safe_get(url: str, **kwargs) -> requests.Response:
    """GET a URL while pinning each connection to an address validated at connect time."""
    assert_safe_url(url)
    with requests.Session() as session:
        adapter = _PinnedIPAdapter()
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        return session.get(url, **kwargs)
