# CTF Heap Spray Automation

## Overview
这是一个自动化 CTF 堆利用的 Skill。通过分析目标程序、制定堆喷策略、
自动化执行和验证堆布局，迭代找到正确的堆喷方案。

## 触发条件
当用户要求分析 CTF 堆题、进行堆喷射、或验证堆布局时激活此 skill。

## 使用的 MCP Tools (ctf-debugger)
- SSH: ssh_connect, ssh_exec, ssh_upload_file, ssh_download_file, ssh_disconnect
- GDB: gdb_start, gdb_run, gdb_continue, gdb_interrupt, gdb_restart, gdb_stop, gdb_command
- Heap: heap_begin_action, heap_end_action, heap_snapshot, heap_get_state
- CTF: ctf_connect, ctf_send, ctf_sendline, ctf_recv, ctf_recv_until, ctf_close, ctf_menu_action

## 工作流程

### Phase 0: 环境准备
1. 向用户确认远程 Linux 连接信息：
   - host, port, username, key_path
   - CTF 二进制文件在远程的路径
   - CTF 服务监听端口（如果是网络服务）
2. 使用 `ssh_connect` 建立 SSH 连接
3. 使用 `ssh_upload_file` 将 heap_logger.py 上传到远程 `~/ctf_tools/heap_logger.py`
   - heap_logger.py 位于本项目 remote_scripts/ 目录
4. 确认远程环境：`ssh_exec("which gdb")`, `ssh_exec("file <binary>")`

### Phase 1: 静态分析
分析 CTF 程序源码或反编译结果，建立堆操作模型：

1. 识别所有用户可控的堆操作：
   - 哪些菜单项/操作触发 malloc（记录 size 是否可控）
   - 哪些菜单项/操作触发 free
   - 有无 edit/show 等操作
   - 每种操作的约束（最大数量、大小限制等）

2. 确定交互协议：
   - 菜单式：记录菜单 prompt（如 "Choice: "）和每个操作的子 prompt
   - 自定义协议：记录消息格式

3. 确定漏洞类型和利用目标：
   - UAF: 需要 free 后让新分配落在相同位置
   - Heap overflow: 需要相邻 chunk 布局
   - Double free: 需要特定 tcache/fastbin 链状态
   - Off-by-one/null: 需要精确的 chunk 边界关系

4. 输出堆操作模型（自己记住即可）：
   ```
   alloc: menu "1", prompts [Size:, Content:], size=user_controlled, max=10
   free:  menu "2", prompts [Index:], frees alloc[index]
   show:  menu "3", prompts [Index:], reads alloc[index]
   edit:  menu "4", prompts [Index:, Content:], writes alloc[index]
   ```

### Phase 2: 制定堆喷策略

根据漏洞和利用目标，设计堆布局策略：

1. 确定目标堆布局（例如）：
   - "free chunk A (0x90)，然后 alloc chunk B (0x90)，B 应该落在 A 的位置"
   - "spray 10 个 0x90 chunk，free 第5个，再 alloc 让新 chunk 占据被 free 的位置"

2. 设计操作序列：
   - 写明每一步的目的
   - 标注关键步骤（用于重点验证）
   - 考虑 tcache/fastbin/unsorted bin 的行为

3. 定义成功条件：
   - 哪个 chunk 应该和哪个 chunk 地址相同/相邻
   - 或者某个 bin 中应该有特定数量的 chunk

### Phase 3: 执行与验证（迭代循环）

对每一轮尝试执行以下步骤：

1. **启动调试环境:**
   ```
   gdb_start("<binary_path>", "~/ctf_tools/heap_logger.py")
   gdb_command("set disable-randomization on")  # 关闭 ASLR
   gdb_run()
   ```

2. **连接 CTF 服务:**
   ```
   ctf_connect("127.0.0.1", <port>)
   ```
   如果程序是通过 stdin/stdout 交互的，需要先用 socat 绑端口：
   ```
   ssh_exec("socat TCP-LISTEN:9999,reuseaddr,fork EXEC:./<binary> &")
   ```

3. **逐步执行策略（每步都采集 delta）:**

   对于普通操作（如 spray）：
   ```
   heap_begin_action("spray_01")
   gdb_continue()  # 让程序继续接收输入
   ctf_menu_action("1", '[{"prompt": "Size:", "value": "128"}]')
   gdb_interrupt()  # 暂停以执行 GDB 命令
   heap_end_action()  # 获取 delta
   ```

   对于批量 spray（相同操作重复N次）：
   ```
   heap_begin_action("spray_batch")
   gdb_continue()
   for i in range(10):
       ctf_menu_action("1", '[{"prompt": "Size:", "value": "128"}]')
   gdb_interrupt()
   heap_end_action()  # 一次性获取整批 delta
   ```

   对于关键步骤（free/occupy）：
   ```
   heap_begin_action("free_target")
   gdb_continue()
   ctf_menu_action("2", '[{"prompt": "Index:", "value": "5"}]')
   gdb_interrupt()
   heap_end_action()  # 仔细检查 delta
   heap_snapshot()    # 关键步骤额外获取完整快照
   ```

4. **分析结果:**
   - 检查每步 delta 的 summary 是否符合预期
   - 关键步骤看完整 delta（ptr 地址是否匹配）
   - 使用 heap_snapshot 验证最终布局

5. **判断成功/失败:**
   - 成功：目标条件满足（如 occupy 步骤的 ptr == free 步骤的 ptr）
   - 失败：进入 Phase 4 调整

### Phase 4: 策略调整

如果布局不符合预期：

1. **分析失败原因:**
   - chunk 没有从预期的 bin 分配？→ 可能是 tcache 满了或 size 不匹配
   - 地址不是前一个 free 的？→ 可能中间有其他分配干扰
   - 分配/释放数量不对？→ 可能程序内部有额外的 malloc/free

2. **调整策略:**
   - 增加/减少 spray 数量（消耗 tcache 或填充 bin）
   - 调整操作顺序
   - 调整 chunk size（确保落入正确的 bin）
   - 清空 tcache 后再 free 以使 chunk 进入 fastbin/unsorted bin

3. **记录历史:**
   - 记住之前尝试过的策略和结果
   - 避免重复相同的失败策略
   - 每轮记录一行摘要：策略关键参数 + 结果

4. **重新执行:**
   ```
   ctf_close()
   gdb_restart()
   ctf_connect(...)
   ```
   然后重复 Phase 3

### 分析规则

- **spray 相同 chunk:** 只需看 batch delta 的总数和地址范围
- **关键步骤（free/occupy）:** 必须看完整 delta，确认具体地址
- **异常检测:** 如果 delta 中事件数与预期不符（如多了未预期的 malloc），
  立即 heap_snapshot 检查完整状态
- **最大重试:** 15 轮后如果仍未成功，汇报当前最好的结果和失败分析，请求用户指导

### 工具使用顺序参考

```
ssh_connect → ssh_upload_file(heap_logger.py)
→ gdb_start(binary, plugin) → gdb_command("set disable-randomization on") → gdb_run
→ ctf_connect
→ [heap_begin → gdb_continue → ctf_action → gdb_interrupt → heap_end] × N
→ heap_snapshot (关键点)
→ 分析结果
→ ctf_close → gdb_restart (下一轮)
```

### 注意事项

1. **GDB 状态管理:** heap-begin/end/snapshot 命令需要程序处于暂停状态（GDB prompt下）。
   执行流程：暂停 → heap-begin → continue → 发送payload → interrupt暂停 → heap-end

2. **超时处理:** ctf_recv/recv_until 可能超时，这通常表示程序在等待更多输入或已崩溃

3. **程序崩溃:** 如果 gdb_continue 后程序崩溃（SIGSEGV等），GDB 会自动暂停并显示信息。
   通过 gdb_command("info signals") 或检查输出判断

4. **ASLR:** 始终在开始时关闭 ASLR: `gdb_command("set disable-randomization on")`
   这样每次运行地址一致，便于验证布局
