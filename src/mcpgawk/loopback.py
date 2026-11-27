"""One rule for every loopback HTTP listener mcpgawk opens: nobody else may bind its port.

`http.server.HTTPServer` sets SO_REUSEADDR. On POSIX that only allows a quick restart on a port in
TIME_WAIT. On Windows SO_REUSEADDR means something else: a SECOND socket may bind a port another
process is already listening on, and connections go to either. Measured on Windows CI 2026-11-24
(W3 class 24): a second bind on the pinned OAuth callback port succeeded, so

  * "this port is taken, try the next one" never fired, and two sign-ins could share one port;
  * another local process could bind the callback port and receive the authorisation code (PKCE
    limits what it can do with it), or bind the panel's port and receive panel requests.

On Windows the listener therefore takes SO_EXCLUSIVEADDRUSE and does not set SO_REUSEADDR. Elsewhere
nothing changes.
"""
from __future__ import annotations

import socket
import sys
from http.server import HTTPServer, ThreadingHTTPServer


def bind_options(platform: str) -> tuple[bool, bool]:
    """(set SO_REUSEADDR, set SO_EXCLUSIVEADDRUSE) for a listener on `platform`. Pure."""
    windows = platform == "win32"
    return (not windows, windows)


class _ExclusivePort:
    """Mixin for socketserver.TCPServer subclasses. `allow_reuse_address` is read by
    TCPServer.server_bind; the exclusive option must be set before the bind."""
    allow_reuse_address = bind_options(sys.platform)[0]

    def server_bind(self) -> None:
        if bind_options(sys.platform)[1]:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)  # type: ignore[attr-defined]
        super().server_bind()  # type: ignore[misc]


class LoopbackHTTPServer(_ExclusivePort, HTTPServer):
    pass


class ThreadingLoopbackHTTPServer(_ExclusivePort, ThreadingHTTPServer):
    pass
