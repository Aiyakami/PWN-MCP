"""CTF Connector - Manages connections to remote CTF services via SSH port forwarding."""

import logging
import socket
import time

import paramiko

logger = logging.getLogger(__name__)


class CTFConnector:
    """Singleton CTF service connector via SSH direct-tcpip channel.

    Connects to a remote CTF service (e.g., a binary listening on a port)
    through SSH port forwarding. Provides pwntools-like send/recv interface.
    """

    _instance: "CTFConnector | None" = None

    def __new__(cls) -> "CTFConnector":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        self.channel: paramiko.Channel | None = None
        self.host: str = ""
        self.port: int = 0
        self._buffer: bytes = b""

    def connect(self, transport: paramiko.Transport, host: str, port: int) -> str:
        """Connect to a remote CTF service via SSH direct-tcpip port forwarding.

        Args:
            transport: Active paramiko Transport from SSHManager.
            host: CTF service address on the remote machine (usually 127.0.0.1).
            port: CTF service port number.

        Returns:
            Connection status message.

        Raises:
            ConnectionError: If connection fails.
        """
        # Close existing connection if any
        if self.channel is not None:
            self.close()

        try:
            self.host = host
            self.port = port
            self.channel = transport.open_channel(
                "direct-tcpip",
                (host, port),
                ("127.0.0.1", 0),
            )
            self.channel.settimeout(5.0)

            msg = f"Connected to CTF service at {host}:{port} via SSH tunnel"
            logger.info(msg)
            return msg

        except Exception as e:
            self.channel = None
            msg = f"Failed to connect to CTF service at {host}:{port}: {e}"
            logger.error(msg)
            raise ConnectionError(msg) from e

    def send(self, data: bytes) -> int:
        """Send raw bytes to the CTF service.

        Args:
            data: Raw bytes to send.

        Returns:
            Number of bytes sent.

        Raises:
            ConnectionError: If not connected.
        """
        if not self.is_connected:
            raise ConnectionError("Not connected to CTF service.")

        sent = self.channel.send(data)
        logger.debug(f"Sent {sent} bytes")
        return sent

    def sendline(self, line: str) -> int:
        """Send a line of text (auto-appends newline).

        Args:
            line: Text line to send.

        Returns:
            Number of bytes sent.

        Raises:
            ConnectionError: If not connected.
        """
        return self.send((line + "\n").encode())

    def recv(self, timeout: float = 2.0) -> bytes:
        """Receive available data, waiting up to timeout seconds.

        Args:
            timeout: Maximum seconds to wait for data.

        Returns:
            Received bytes.

        Raises:
            ConnectionError: If not connected.
        """
        if not self.is_connected:
            raise ConnectionError("Not connected to CTF service.")

        self.channel.settimeout(timeout)
        data = b""
        try:
            while True:
                chunk = self.channel.recv(4096)
                if not chunk:
                    break
                data += chunk
                # Brief wait to see if more data is coming
                time.sleep(0.05)
                if not self.channel.recv_ready():
                    break
        except socket.timeout:
            pass

        return data

    def recv_until(self, pattern: str, timeout: float = 5.0) -> bytes:
        """Receive data until the specified pattern is found.

        Args:
            pattern: Text pattern to match (e.g., "Choice: ", ">>>").
            timeout: Maximum seconds to wait.

        Returns:
            All received data up to and including the pattern match.

        Raises:
            ConnectionError: If not connected.
        """
        if not self.is_connected:
            raise ConnectionError("Not connected to CTF service.")

        self.channel.settimeout(timeout)
        data = b""
        pattern_bytes = pattern.encode()
        end_time = time.time() + timeout

        while time.time() < end_time:
            try:
                chunk = self.channel.recv(1024)
                if not chunk:
                    break
                data += chunk
                if pattern_bytes in data:
                    break
            except socket.timeout:
                break

        return data

    def close(self) -> str:
        """Close the connection to the CTF service.

        Returns:
            Disconnection confirmation message.
        """
        host_info = f"{self.host}:{self.port}" if self.host else "unknown"
        if self.channel:
            try:
                self.channel.close()
            except Exception:
                pass
            self.channel = None
        self.host = ""
        self.port = 0
        self._buffer = b""

        msg = f"Disconnected from CTF service at {host_info}"
        logger.info(msg)
        return msg

    @property
    def is_connected(self) -> bool:
        """Check if the CTF connection is active."""
        if self.channel is None:
            return False
        transport = self.channel.get_transport()
        return transport is not None and transport.is_active()


# Global singleton instance
ctf_connector = CTFConnector()
