"""GDB-related MCP Tools for CTF Debugger."""

import asyncio
import logging

from src.gdb_controller import gdb_controller
from src.ssh_manager import ssh_manager

logger = logging.getLogger(__name__)


def register_gdb_tools(server) -> None:
    """Register all GDB tools with the MCP server.

    Args:
        server: The MCP Server instance to register tools on.
    """

    @server.tool()
    async def gdb_start(binary_path: str, plugin_path: str = "") -> str:
        """启动 GDB 调试会话，加载目标二进制程序和可选的 GDB Python 插件。

        Args:
            binary_path: 远程 Linux 上目标二进制文件的绝对路径
            plugin_path: 可选，GDB Python 插件脚本路径（如 heap_logger.py）

        Returns:
            GDB 启动输出信息
        """
        if not ssh_manager.is_connected:
            return "Error: Not connected to any SSH server. Use ssh_connect first."

        transport = ssh_manager.get_transport()
        if transport is None:
            return "Error: SSH transport not available. Reconnect via ssh_connect."

        try:
            result = await asyncio.to_thread(
                gdb_controller.start,
                transport=transport,
                binary_path=binary_path,
                plugin_path=plugin_path if plugin_path else None,
            )
            return result
        except RuntimeError as e:
            return f"Error: {e}"
        except Exception as e:
            logger.error(f"Unexpected error in gdb_start: {e}")
            return f"Error starting GDB: {e}"

    @server.tool()
    async def gdb_run() -> str:
        """在 GDB 中运行目标程序。等同于 GDB 的 'run' 命令。

        Returns:
            run 命令的输出
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."

        try:
            result = await asyncio.to_thread(gdb_controller.run)
            return result
        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in gdb_run: {e}")
            return f"Error: {e}"

    @server.tool()
    async def gdb_continue() -> str:
        """继续执行被暂停的程序。等同于 GDB 的 'continue' 命令。

        Returns:
            continue 命令的输出
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."

        try:
            result = await asyncio.to_thread(gdb_controller.continue_exec)
            return result
        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in gdb_continue: {e}")
            return f"Error: {e}"

    @server.tool()
    async def gdb_continue_background() -> str:
        """让 GDB 后台继续执行目标程序，立即返回 prompt。

        用于请求粒度 heaplog：先设置请求完成断点，然后调用本工具让程序
        继续运行；随后发送网络请求，等断点命中后再 heap_end_action。
        内部执行:
            set target-async on
            continue&

        Returns:
            GDB 对 continue& 的输出。
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."

        try:
            await asyncio.to_thread(gdb_controller.send_command, "set target-async on")
            result = await asyncio.to_thread(
                gdb_controller.send_command, "continue&", 5
            )
            return result if result else "Program continued in background."
        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in gdb_continue_background: {e}")
            return f"Error: {e}"

    @server.tool()
    async def gdb_interrupt() -> str:
        """中断正在运行的程序（发送 Ctrl-C）。用于暂停程序以执行 GDB 命令。

        Returns:
            中断后的输出
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."

        try:
            result = await asyncio.to_thread(gdb_controller.interrupt)
            return result
        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in gdb_interrupt: {e}")
            return f"Error: {e}"

    @server.tool()
    async def gdb_pause() -> str:
        """临时暂停正在运行的调试目标，等价于 gdb_interrupt。

        用于堆布局过程中在关键包发送后暂停程序，然后调用 gdb_memory /
        gdb_chunk / gdb_command("x/..") 查看指定内存区域。

        注意：本项目大量使用 ``continue&`` 让 inferior 后台运行，此时 GDB
        已经返回 prompt。对 prompt 发送 Ctrl-C 只会中断 GDB 自身输入，未必
        会暂停后台 inferior；因此这里优先执行 GDB 的 ``interrupt`` 命令，
        只有在 foreground continue 无 prompt 的场景下才回退到 PTY Ctrl-C。

        Returns:
            暂停后的 GDB 输出。
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."
        try:
            try:
                out = await asyncio.to_thread(
                    gdb_controller.send_command, "interrupt", 5
                )
                if out and "not running" not in out.lower():
                    return out
                # If GDB says the program is not running, return that useful state.
                if out:
                    return out
            except TimeoutError:
                pass
            return await asyncio.to_thread(gdb_controller.interrupt)
        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in gdb_pause: {e}")
            return f"Error: {e}"

    @server.tool()
    async def gdb_restart() -> str:
        """重启目标程序（kill 当前进程后重新 run）。

        Returns:
            重启后的输出
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."

        try:
            result = await asyncio.to_thread(gdb_controller.restart)
            return result
        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in gdb_restart: {e}")
            return f"Error: {e}"

    @server.tool()
    async def gdb_stop() -> str:
        """退出 GDB 会话，关闭调试连接。

        Returns:
            退出确认信息
        """
        if not gdb_controller.is_running:
            return "GDB is not currently running."

        try:
            await asyncio.to_thread(gdb_controller.stop)
            return "GDB session stopped successfully."
        except Exception as e:
            logger.error(f"Error in gdb_stop: {e}")
            return f"Error stopping GDB: {e}"

    @server.tool()
    async def gdb_command(cmd: str, timeout: int = 10) -> str:
        """发送任意 GDB/pwndbg 命令并返回输出。

        可以执行任何 GDB 命令，如 'info functions', 'break main', 'heap', 'bins' 等。
        命令执行后等待 GDB prompt 返回完整输出。

        Args:
            cmd: 要执行的 GDB 命令字符串
            timeout: 等待 GDB prompt 返回的秒数，复杂请求的 finish 可调大

        Returns:
            命令的完整输出
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."

        try:
            result = await asyncio.to_thread(gdb_controller.send_command, cmd, timeout)
            return result
        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in gdb_command: {e}")
            return f"Error: {e}"

    @server.tool()
    async def gdb_memory(
        address: str,
        size: int = 0x100,
        word_size: int = 4,
        pause_first: bool = False,
        include_bytes: bool = True,
        include_words: bool = True,
    ) -> str:
        """查看指定内存区域，适合模型检查 source/next chunk/victim 附近内容。

        会执行 GDB 的 x 命令输出字节和按 word_size 分组的数值。地址支持
        表达式/十六进制，如 "0x57eebce8"、"$esp"、"0x57eebce8+0x40"。

        Args:
            address: 起始地址或 GDB 表达式。
            size: 查看字节数。
            word_size: 分组大小，1/2/4/8；4 对 i386 chunk header 最常用。
            pause_first: 若为 True，先 Ctrl-C 暂停目标。
            include_bytes: 是否输出 x/Nxb。
            include_words: 是否输出 x/Nxw/xg 等分组视图。

        Returns:
            内存 dump 文本。
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."
        try:
            parts = []
            if pause_first:
                parts.append("=== pause ===")
                parts.append(await asyncio.to_thread(gdb_controller.interrupt))
            if include_bytes:
                count_b = max(1, int(size))
                parts.append(f"=== bytes: x/{count_b}xb {address} ===")
                parts.append(
                    await asyncio.to_thread(
                        gdb_controller.send_command, f"x/{count_b}xb {address}", 10
                    )
                )
            if include_words:
                ws = int(word_size or 4)
                if ws <= 1:
                    unit = "b"
                elif ws == 2:
                    unit = "h"
                elif ws == 8:
                    unit = "g"
                else:
                    unit = "w"
                    ws = 4
                count_w = max(1, int(size) // ws)
                parts.append(f"=== words: x/{count_w}x{unit} {address} ===")
                parts.append(
                    await asyncio.to_thread(
                        gdb_controller.send_command, f"x/{count_w}x{unit} {address}", 10
                    )
                )
            return "\n".join(parts)
        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in gdb_memory: {e}")
            return f"Error: {e}"

    @server.tool()
    async def gdb_chunk(
        chunk_addr: str,
        context: int = 0x80,
        pause_first: bool = False,
        try_pwndbg: bool = True,
    ) -> str:
        """查看 glibc malloc chunk header 和附近内存。

        对 i386 常用: chunk_addr 指向 chunk header，user 指针通常是
        chunk_addr+0x8。工具会打印 prev_size/size 字段、chunk 附近内存，
        并可尝试调用 pwndbg 的 malloc_chunk/vis/heap 命令。

        Args:
            chunk_addr: chunk header 地址，例如 source/next chunk 地址。
            context: dump 的上下文字节数。
            pause_first: 是否先暂停目标。
            try_pwndbg: 是否尝试 pwndbg malloc_chunk 命令。

        Returns:
            chunk 信息和内存 dump。
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."
        try:
            parts = []
            if pause_first:
                parts.append("=== pause ===")
                parts.append(await asyncio.to_thread(gdb_controller.interrupt))
            expr = str(chunk_addr)
            parts.append("=== chunk header fields ===")
            parts.append(await asyncio.to_thread(gdb_controller.send_command, f"p/x *(unsigned int*)({expr})", 10))
            parts.append(await asyncio.to_thread(gdb_controller.send_command, f"p/x *(unsigned int*)({expr}+4)", 10))
            parts.append("=== chunk memory ===")
            parts.append(await asyncio.to_thread(gdb_controller.send_command, f"x/{max(1, context//4)}xw {expr}", 10))
            if try_pwndbg:
                parts.append("=== pwndbg malloc_chunk (best effort) ===")
                try:
                    parts.append(
                        await asyncio.to_thread(
                            gdb_controller.send_command, f"malloc_chunk {expr}", 5
                        )
                    )
                except Exception as e:
                    parts.append(f"(malloc_chunk unavailable: {e})")
            return "\n".join(parts)
        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in gdb_chunk: {e}")
            return f"Error: {e}"

    @server.tool()
    async def gdb_source_window(
        source_chunk: str,
        source_size: int = 0x40,
        before: int = 0x40,
        after: int = 0x300,
        pause_first: bool = False,
    ) -> str:
        """围绕 SLPParseSrvUrl source chunk 查看溢出相关窗口。

        会 dump:
        - source_chunk-before 到 source_chunk+source_size+after 的内存
        - next_chunk = source_chunk + source_size 的 chunk header

        Args:
            source_chunk: source chunk header 地址。
            source_size: source 实际 chunk 大小，通常 chunk_sz & ~7，例如 0x40。
            before: source 前方查看字节数。
            after: next chunk 后方查看字节数。
            pause_first: 是否先暂停。

        Returns:
            source/next chunk 周边内存。
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."
        try:
            parts = []
            if pause_first:
                parts.append("=== pause ===")
                parts.append(await asyncio.to_thread(gdb_controller.interrupt))
            src = str(source_chunk)
            start_expr = f"({src})-{int(before)}"
            total = int(before) + int(source_size) + int(after)
            next_expr = f"({src})+{int(source_size)}"
            parts.append(f"=== source window: {start_expr}, total={hex(total)} ===")
            parts.append(
                await asyncio.to_thread(
                    gdb_controller.send_command, f"x/{max(1,total//4)}xw {start_expr}", 10
                )
            )
            parts.append(f"=== next chunk header: {next_expr} ===")
            parts.append(
                await asyncio.to_thread(
                    gdb_controller.send_command, f"x/8xw {next_expr}", 10
                )
            )
            return "\n".join(parts)
        except TimeoutError as e:
            return f"Timeout: {e}"
        except Exception as e:
            logger.error(f"Error in gdb_source_window: {e}")
            return f"Error: {e}"

    @server.tool()
    async def gdb_read_output(timeout: float = 2.0) -> str:
        """读取 GDB 当前输出缓冲区中的内容。

        不等待 prompt，仅读取当前可用的输出。用于查看正在运行程序的输出。

        Args:
            timeout: 等待输出的最大秒数

        Returns:
            当前缓冲区中的输出内容
        """
        if not gdb_controller.is_running:
            return "Error: GDB is not running. Use gdb_start first."

        try:
            result = await asyncio.to_thread(gdb_controller.read_output, timeout)
            if not result:
                return "(no output available)"
            return result
        except Exception as e:
            logger.error(f"Error in gdb_read_output: {e}")
            return f"Error: {e}"
