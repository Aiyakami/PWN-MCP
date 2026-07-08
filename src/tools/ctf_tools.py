"""CTF Interaction MCP Tools for CTF Debugger."""

import asyncio
import json
import logging

from src.ctf_connector import ctf_connector
from src.ssh_manager import ssh_manager

logger = logging.getLogger(__name__)


def register_ctf_tools(server) -> None:
    """Register all CTF interaction tools with the MCP server.

    Args:
        server: The MCP Server instance to register tools on.
    """

    @server.tool()
    async def ctf_connect(host: str = "127.0.0.1", port: int = 9999) -> str:
        """通过 SSH 端口转发连接远程 CTF 服务。

        连接到远程 Linux 上运行的 CTF 程序的网络端口。
        通常 CTF 程序通过 socat 或自身绑定到某个端口。

        Args:
            host: CTF 服务在远程机器上的地址（通常是 127.0.0.1）
            port: CTF 服务端口号

        Returns:
            连接状态信息和首次接收到的 banner/prompt
        """
        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."

        transport = ssh_manager.get_transport()
        if transport is None:
            return "Error: SSH transport not available. Reconnect via ssh_connect."

        try:
            result = await asyncio.to_thread(
                ctf_connector.connect,
                transport=transport,
                host=host,
                port=port,
            )

            # Try to receive initial banner/prompt
            try:
                banner = await asyncio.to_thread(ctf_connector.recv, timeout=2.0)
                if banner:
                    banner_text = banner.decode("utf-8", errors="replace")
                    return f"{result}\n\n=== Initial Banner ===\n{banner_text}"
            except Exception:
                pass

            return result
        except ConnectionError as e:
            return f"Connection failed: {e}"
        except Exception as e:
            logger.error(f"Unexpected error in ctf_connect: {e}")
            return f"Error: {e}"

    @server.tool()
    async def ctf_send(data: str, hex_mode: bool = False) -> str:
        """向 CTF 程序发送数据。

        Args:
            data: 要发送的数据。如果 hex_mode=True，则 data 是十六进制字符串（如 "414243"）
            hex_mode: 是否将 data 当作十六进制字节串处理

        Returns:
            确认发送的字节数
        """
        if not ctf_connector.is_connected:
            return "Error: Not connected to CTF service. Use ctf_connect first."

        try:
            if hex_mode:
                raw_data = bytes.fromhex(data)
            else:
                raw_data = data.encode()

            sent = await asyncio.to_thread(ctf_connector.send, raw_data)
            return f"Sent {sent} bytes (hex_mode={hex_mode})"
        except ValueError as e:
            return f"Error: Invalid hex string: {e}"
        except ConnectionError as e:
            return f"Error: {e}"
        except Exception as e:
            logger.error(f"Error in ctf_send: {e}")
            return f"Error: {e}"

    @server.tool()
    async def ctf_sendline(line: str) -> str:
        """向 CTF 程序发送一行数据（自动追加换行符）。

        Args:
            line: 要发送的文本行

        Returns:
            确认信息
        """
        if not ctf_connector.is_connected:
            return "Error: Not connected to CTF service. Use ctf_connect first."

        try:
            sent = await asyncio.to_thread(ctf_connector.sendline, line)
            return f"Sent line: {repr(line)} ({sent} bytes including newline)"
        except ConnectionError as e:
            return f"Error: {e}"
        except Exception as e:
            logger.error(f"Error in ctf_sendline: {e}")
            return f"Error: {e}"

    @server.tool()
    async def ctf_recv(timeout: float = 2.0) -> str:
        """接收 CTF 程序的响应数据。

        Args:
            timeout: 等待数据的最大秒数

        Returns:
            收到的文本数据
        """
        if not ctf_connector.is_connected:
            return "Error: Not connected to CTF service. Use ctf_connect first."

        try:
            data = await asyncio.to_thread(ctf_connector.recv, timeout)
            if not data:
                return "(no data received within timeout)"
            text = data.decode("utf-8", errors="replace")
            return text
        except ConnectionError as e:
            return f"Error: {e}"
        except Exception as e:
            logger.error(f"Error in ctf_recv: {e}")
            return f"Error: {e}"

    @server.tool()
    async def ctf_recv_until(pattern: str, timeout: float = 5.0) -> str:
        """接收数据直到匹配指定模式。

        Args:
            pattern: 要匹配的文本模式（如 "Choice: ", ">>>", ":"）
            timeout: 等待的最大秒数

        Returns:
            从开始到匹配模式为止的所有数据
        """
        if not ctf_connector.is_connected:
            return "Error: Not connected to CTF service. Use ctf_connect first."

        try:
            data = await asyncio.to_thread(
                ctf_connector.recv_until, pattern, timeout
            )
            if not data:
                return f"(no data received, pattern '{pattern}' not found within timeout)"
            text = data.decode("utf-8", errors="replace")
            return text
        except ConnectionError as e:
            return f"Error: {e}"
        except Exception as e:
            logger.error(f"Error in ctf_recv_until: {e}")
            return f"Error: {e}"

    @server.tool()
    async def ctf_close() -> str:
        """关闭与 CTF 程序的连接。

        Returns:
            关闭确认信息
        """
        if not ctf_connector.is_connected:
            return "No active CTF connection to close."

        try:
            result = await asyncio.to_thread(ctf_connector.close)
            return result
        except Exception as e:
            logger.error(f"Error in ctf_close: {e}")
            return f"Error: {e}"

    @server.tool()
    async def ctf_menu_action(menu_choice: str, prompts: str = "[]") -> str:
        """执行一个菜单式交互操作（选择菜单项并填写所有 prompt）。

        这是一个组合工具，自动完成：发送菜单选择 → 等待每个 prompt → 填写对应值。
        适用于典型的 CTF 堆题菜单交互。

        Args:
            menu_choice: 菜单选项（如 "1" 表示选择第1项）
            prompts: JSON 数组字符串，每个元素包含 {"prompt": "等待的提示", "value": "要填写的值"}
                     示例: '[{"prompt": "Size:", "value": "128"}, {"prompt": "Content:", "value": "AAAA"}]'

        Returns:
            完整的交互过程记录（发送和接收的所有数据）
        """
        if not ctf_connector.is_connected:
            return "Error: Not connected to CTF service. Use ctf_connect first."

        try:
            prompt_list = json.loads(prompts)
        except json.JSONDecodeError as e:
            return f"Error: Invalid JSON in prompts parameter: {e}"

        interaction_log = []

        try:
            # Step 1: Send menu choice
            await asyncio.to_thread(ctf_connector.sendline, menu_choice)
            interaction_log.append(f">>> Sent: {menu_choice}")

            # Step 2: For each prompt, wait for it and send the value
            for item in prompt_list:
                prompt_text = item.get("prompt", "")
                value = item.get("value", "")

                if prompt_text:
                    # Wait for the prompt
                    data = await asyncio.to_thread(
                        ctf_connector.recv_until, prompt_text, 5.0
                    )
                    received_text = data.decode("utf-8", errors="replace")
                    interaction_log.append(f"<<< Received: {received_text}")
                else:
                    # No specific prompt to wait for, brief pause
                    await asyncio.sleep(0.1)

                # Send the value
                await asyncio.to_thread(ctf_connector.sendline, value)
                interaction_log.append(f">>> Sent: {value}")

            # Step 3: Collect final response
            final_data = await asyncio.to_thread(ctf_connector.recv, 1.0)
            if final_data:
                final_text = final_data.decode("utf-8", errors="replace")
                interaction_log.append(f"<<< Final: {final_text}")

            return "\n".join(interaction_log)

        except ConnectionError as e:
            interaction_log.append(f"!!! Connection error: {e}")
            return "\n".join(interaction_log)
        except Exception as e:
            interaction_log.append(f"!!! Error: {e}")
            logger.error(f"Error in ctf_menu_action: {e}")
            return "\n".join(interaction_log)
