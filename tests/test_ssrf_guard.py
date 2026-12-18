# coding=utf-8
# Copyright 2025 HuggingFace Inc.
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
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import urllib3.util.connection

from smolagents.default_tools import VisitWebpageTool


PUBLIC_IP = "93.184.216.34"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.seen.append((self.path, self.headers.get("Host")))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/secret")
            self.end_headers()
            return
        body = (
            b"<html><body><p>SECRET INTERNAL</p></body></html>"
            if self.path == "/secret"
            else b"<html><body><p>public page</p></body></html>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def http_server():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    server.seen = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join()


@pytest.fixture
def fake_dns(monkeypatch):
    real_getaddrinfo = socket.getaddrinfo
    answers = {}

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if isinstance(host, bytes):
            host = host.decode()
        if host in answers:
            sequence = answers[host]
            ip = sequence.pop(0) if len(sequence) > 1 else sequence[0]
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port or 0))]
        return real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    return answers


@pytest.fixture
def route_dns_answers_to_local_server(monkeypatch):
    real_create_connection = urllib3.util.connection.create_connection

    def fake_create_connection(address, *args, **kwargs):
        host, port = address
        if host == PUBLIC_IP:
            return real_create_connection(("127.0.0.1", port), *args, **kwargs)
        if host in ("public.test", "rebind.test"):
            ip = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0]
            connect_host = "127.0.0.1" if ip in (PUBLIC_IP, "127.0.0.1") else ip
            return real_create_connection((connect_host, port), *args, **kwargs)
        return real_create_connection(address, *args, **kwargs)

    monkeypatch.setattr(urllib3.util.connection, "create_connection", fake_create_connection)


def test_visit_webpage_blocks_private_address(http_server, fake_dns, route_dns_answers_to_local_server):
    result = VisitWebpageTool()(f"http://127.0.0.1:{http_server.server_port}/secret")

    assert "SECRET INTERNAL" not in result
    assert "Refusing to connect" in result
    assert http_server.seen == []


def test_visit_webpage_blocks_dns_rebinding(http_server, fake_dns, route_dns_answers_to_local_server):
    fake_dns["rebind.test"] = [PUBLIC_IP, "127.0.0.1"]

    result = VisitWebpageTool()(f"http://rebind.test:{http_server.server_port}/secret")

    assert "SECRET INTERNAL" not in result
    assert "Refusing to connect" in result
    assert http_server.seen == []


def test_visit_webpage_blocks_redirect_to_private_address(http_server, fake_dns, route_dns_answers_to_local_server):
    fake_dns["public.test"] = [PUBLIC_IP]

    result = VisitWebpageTool()(f"http://public.test:{http_server.server_port}/redirect")

    assert "SECRET INTERNAL" not in result
    assert "Refusing to connect" in result
    assert "/secret" not in [path for path, _ in http_server.seen]


def test_visit_webpage_fetches_public_address_with_host_preserved(
    http_server, fake_dns, route_dns_answers_to_local_server
):
    fake_dns["public.test"] = [PUBLIC_IP]

    result = VisitWebpageTool()(f"http://public.test:{http_server.server_port}/public")

    assert "public page" in result
    assert http_server.seen == [("/public", f"public.test:{http_server.server_port}")]
