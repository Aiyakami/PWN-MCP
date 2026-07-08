"""SSH Connection Manager - Singleton pattern SSH connection handler using paramiko."""

import logging
import paramiko

logger = logging.getLogger(__name__)


class SSHManager:
    """Singleton SSH connection manager.

    Manages a single paramiko SSH connection including Transport and SFTPClient.
    Designed for use in CTF debugging scenarios where one remote target is connected at a time.
    """

    _instance: "SSHManager | None" = None

    def __new__(cls) -> "SSHManager":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        self._client: paramiko.SSHClient | None = None
        self._transport: paramiko.Transport | None = None
        self._sftp: paramiko.SFTPClient | None = None
        self._host: str = ""
        self._port: int = 22
        self._username: str = ""

    def connect(
        self,
        host: str,
        port: int = 22,
        username: str = "root",
        key_path: str | None = None,
        password: str | None = None,
    ) -> str:
        """Establish SSH connection to remote host.

        Args:
            host: Remote host address.
            port: SSH port number.
            username: SSH username.
            key_path: Path to private key file (optional).
            password: Password for authentication (optional).

        Returns:
            Connection status message.
        """
        # Disconnect existing connection if any
        if self._client is not None:
            self.disconnect()

        try:
            self._client = paramiko.SSHClient()
            self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

            connect_kwargs: dict = {
                "hostname": host,
                "port": port,
                "username": username,
            }

            if key_path:
                connect_kwargs["key_filename"] = key_path
            if password:
                connect_kwargs["password"] = password

            self._client.connect(**connect_kwargs)
            self._transport = self._client.get_transport()
            self._sftp = self._client.open_sftp()

            self._host = host
            self._port = port
            self._username = username

            msg = f"Successfully connected to {username}@{host}:{port}"
            logger.info(msg)
            return msg

        except Exception as e:
            self._cleanup()
            msg = f"Failed to connect to {username}@{host}:{port}: {e}"
            logger.error(msg)
            raise ConnectionError(msg) from e

    def exec_command(self, command: str) -> tuple[str, str, int]:
        """Execute a command on the remote host.

        Args:
            command: Shell command to execute.

        Returns:
            Tuple of (stdout, stderr, exit_code).

        Raises:
            ConnectionError: If not connected.
        """
        if not self.is_connected:
            raise ConnectionError("Not connected to any SSH server.")

        try:
            stdin, stdout, stderr = self._client.exec_command(command)
            exit_code = stdout.channel.recv_exit_status()
            stdout_str = stdout.read().decode("utf-8", errors="replace")
            stderr_str = stderr.read().decode("utf-8", errors="replace")
            return stdout_str, stderr_str, exit_code
        except Exception as e:
            logger.error(f"Command execution failed: {e}")
            raise

    def upload_file(self, local_path: str, remote_path: str) -> str:
        """Upload a file to the remote host via SFTP.

        Args:
            local_path: Local file path to upload.
            remote_path: Destination path on remote host.

        Returns:
            Confirmation message.

        Raises:
            ConnectionError: If not connected.
        """
        if not self.is_connected:
            raise ConnectionError("Not connected to any SSH server.")

        if self._sftp is None:
            raise ConnectionError("SFTP session not available.")

        try:
            self._sftp.put(local_path, remote_path)
            msg = f"Successfully uploaded {local_path} -> {remote_path}"
            logger.info(msg)
            return msg
        except Exception as e:
            msg = f"Upload failed: {e}"
            logger.error(msg)
            raise

    def download_file(self, remote_path: str) -> str:
        """Download file content from the remote host via SFTP.

        Args:
            remote_path: Path to file on remote host.

        Returns:
            File content as string.

        Raises:
            ConnectionError: If not connected.
        """
        if not self.is_connected:
            raise ConnectionError("Not connected to any SSH server.")

        if self._sftp is None:
            raise ConnectionError("SFTP session not available.")

        try:
            with self._sftp.open(remote_path, "r") as f:
                content = f.read().decode("utf-8", errors="replace")
            logger.info(f"Successfully downloaded {remote_path}")
            return content
        except Exception as e:
            msg = f"Download failed: {e}"
            logger.error(msg)
            raise

    def disconnect(self) -> str:
        """Disconnect from the remote host.

        Returns:
            Disconnection confirmation message.
        """
        host_info = f"{self._username}@{self._host}:{self._port}" if self._host else "unknown"
        self._cleanup()
        msg = f"Disconnected from {host_info}"
        logger.info(msg)
        return msg

    @property
    def is_connected(self) -> bool:
        """Check if SSH connection is active."""
        if self._client is None or self._transport is None:
            return False
        return self._transport.is_active()

    def get_transport(self) -> paramiko.Transport | None:
        """Return the underlying paramiko Transport.

        Useful for creating additional channels (e.g., PTY for GDB).

        Returns:
            The active Transport or None if not connected.
        """
        if self.is_connected:
            return self._transport
        return None

    def _cleanup(self) -> None:
        """Clean up all connection resources."""
        if self._sftp:
            try:
                self._sftp.close()
            except Exception:
                pass
            self._sftp = None

        if self._client:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

        self._transport = None
        self._host = ""
        self._port = 22
        self._username = ""


# Global singleton instance
ssh_manager = SSHManager()
