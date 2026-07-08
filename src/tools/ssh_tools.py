"""SSH-related MCP Tools for CTF Debugger."""

import asyncio
import logging

from src.ssh_manager import ssh_manager

logger = logging.getLogger(__name__)


def register_ssh_tools(server) -> None:
    """Register all SSH tools with the MCP server.

    Args:
        server: The MCP Server instance to register tools on.
    """

    @server.tool()
    async def ssh_connect(
        host: str,
        port: int = 22,
        username: str = "root",
        key_path: str = "",
        password: str = "",
    ) -> str:
        """Establish an SSH connection to a remote host.

        Connect to a remote server for CTF debugging. Supports both
        key-based and password-based authentication.

        Args:
            host: Remote host address (IP or hostname).
            port: SSH port number (default: 22).
            username: SSH username (default: root).
            key_path: Path to SSH private key file (optional).
            password: SSH password (optional).

        Returns:
            Connection status message.
        """
        try:
            result = await asyncio.to_thread(
                ssh_manager.connect,
                host=host,
                port=port,
                username=username,
                key_path=key_path if key_path else None,
                password=password if password else None,
            )
            return result
        except ConnectionError as e:
            return f"Connection failed: {e}"
        except Exception as e:
            logger.error(f"Unexpected error in ssh_connect: {e}")
            return f"Error: {e}"

    @server.tool()
    async def ssh_exec(command: str) -> str:
        """Execute a command on the remote host via SSH.

        Run a shell command on the connected remote server and return
        the combined output including stdout, stderr, and exit code.

        Args:
            command: Shell command to execute on the remote host.

        Returns:
            Formatted string with stdout, stderr, and exit code.
        """
        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."

        try:
            stdout, stderr, exit_code = await asyncio.to_thread(
                ssh_manager.exec_command, command
            )
            result = f"stdout: {stdout}\nstderr: {stderr}\nexit_code: {exit_code}"
            return result
        except Exception as e:
            logger.error(f"Command execution error: {e}")
            return f"Error executing command: {e}"

    @server.tool()
    async def ssh_upload_file(local_path: str, remote_path: str) -> str:
        """Upload a local file to the remote host via SFTP.

        Transfer a file from the local machine to the connected remote server.

        Args:
            local_path: Path to the local file to upload.
            remote_path: Destination path on the remote host.

        Returns:
            Upload confirmation message.
        """
        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."

        try:
            result = await asyncio.to_thread(
                ssh_manager.upload_file, local_path, remote_path
            )
            return result
        except Exception as e:
            logger.error(f"Upload error: {e}")
            return f"Error uploading file: {e}"

    @server.tool()
    async def ssh_download_file(remote_path: str) -> str:
        """Download and read a file from the remote host via SFTP.

        Retrieve the text content of a file from the connected remote server.

        Args:
            remote_path: Path to the file on the remote host.

        Returns:
            The text content of the remote file.
        """
        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."

        try:
            content = await asyncio.to_thread(
                ssh_manager.download_file, remote_path
            )
            return content
        except Exception as e:
            logger.error(f"Download error: {e}")
            return f"Error downloading file: {e}"

    @server.tool()
    async def ssh_disconnect() -> str:
        """Disconnect from the current SSH session.

        Close the active SSH connection and release all resources.

        Returns:
            Disconnection confirmation message.
        """
        if not ssh_manager.is_connected:
            return "No active SSH connection to disconnect."

        try:
            result = await asyncio.to_thread(ssh_manager.disconnect)
            return result
        except Exception as e:
            logger.error(f"Disconnect error: {e}")
            return f"Error disconnecting: {e}"
