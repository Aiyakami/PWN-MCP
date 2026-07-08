# CTF Debugger MCP Server

基于 MCP (Model Context Protocol) 的 CTF 远程调试工具服务器。通过 SSH 连接远程靶机，提供命令执行、文件传输等功能，为 AI 辅助 CTF 解题提供基础设施。

## 安装

```bash
cd ctf-debugger
pip install -e .
```

## 运行

### 作为 MCP Server 启动（stdio transport）

```bash
# 通过入口点启动
ctf-debugger

# 或通过 Python 模块方式启动
python -m ctf_debugger

# 或直接运行
python src/server.py
```

### MCP 客户端配置示例

在 MCP 客户端配置文件中添加：

```json
{
  "mcpServers": {
    "ctf-debugger": {
      "command": "python",
      "args": ["-m", "ctf_debugger"],
      "cwd": "/path/to/ctf-debugger"
    }
  }
}
```

## 支持的 Tools

| Tool | 说明 |
|------|------|
| `ssh_connect` | 建立 SSH 连接到远程靶机 |
| `ssh_exec` | 在远程主机上执行 Shell 命令 |
| `ssh_upload_file` | 通过 SFTP 上传文件到远程主机 |
| `ssh_download_file` | 通过 SFTP 下载远程文件内容 |
| `ssh_disconnect` | 断开当前 SSH 连接 |

## 项目结构

```
ctf-debugger/
├── pyproject.toml          # 项目配置与依赖
├── __main__.py             # 模块入口
├── src/
│   ├── __init__.py
│   ├── server.py           # MCP Server 入口
│   ├── ssh_manager.py      # SSH 连接管理器（单例）
│   └── tools/
│       ├── __init__.py
│       └── ssh_tools.py    # SSH 相关 MCP Tools
└── README.md
```

## 技术栈

- **MCP SDK**: Python MCP SDK，提供 MCP 协议支持
- **Paramiko**: SSH2 协议实现，提供 SSH 连接和 SFTP 功能
- **asyncio**: 异步运行时，MCP tools 通过 `asyncio.to_thread` 桥接同步的 paramiko 调用
