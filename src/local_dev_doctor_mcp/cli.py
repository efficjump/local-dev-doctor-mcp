"""Command-line entry point."""

from __future__ import annotations

import argparse
import os
from typing import Literal

from local_dev_doctor_mcp.server import create_server


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description="Local Dev Doctor MCP server")
    value.add_argument("--transport", choices=("stdio", "streamable-http"), default="stdio")
    value.add_argument("--host", default=os.getenv("LOCAL_DEV_DOCTOR_HOST", "127.0.0.1"))
    value.add_argument("--port", type=int, default=int(os.getenv("LOCAL_DEV_DOCTOR_PORT", "8769")))
    return value


def main() -> None:
    args = parser().parse_args()
    server = create_server(host=args.host, port=args.port)
    transport: Literal["stdio", "streamable-http"] = (
        "streamable-http" if args.transport == "streamable-http" else "stdio"
    )
    server.run(transport=transport)
