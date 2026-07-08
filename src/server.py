"""CTF Debugger MCP Server - Main entry point."""

import logging

from mcp.server.fastmcp import FastMCP

from src.tools.ssh_tools import register_ssh_tools
from src.tools.gdb_tools import register_gdb_tools
from src.tools.heap_tools import register_heap_tools
from src.tools.ctf_tools import register_ctf_tools
from src.tools.ida_tools import register_ida_tools

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

# Create MCP Server instance.
#
# The current Python MCP SDK exposes the decorator-based `tool()` helper on
# FastMCP, not on the low-level `mcp.server.Server` class.  Keep the rest of the
# tool modules decorator-compatible by using FastMCP here.
server = FastMCP("ctf-debugger")

# Register all tools
register_ssh_tools(server)
register_gdb_tools(server)
register_heap_tools(server)
register_ctf_tools(server)
register_ida_tools(server)


def main() -> None:
    """Main entry point for the CTF Debugger MCP Server."""
    logger.info("Starting CTF Debugger MCP Server...")
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
