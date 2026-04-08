# 木马样本静态分析记录（不执行样本）

- 分析日期：2026-04-09
- 分析方式：纯静态分析（文件读取、哈希、PE结构、字符串、反汇编片段、资源解包）
- 安全边界：未执行任何可疑 EXE/DLL，未联网运行样本，未注入/调试运行，未修改系统关键配置

## 1. 样本范围

### 1.1 目录A
`comain_ev2c34`

包含文件：
- `ev2c34.exe`
- `ap.asin`
- `bnymir.ou`
- `bteuns.pt`
- `cmrsk.ce`
- `fhkan.oi`
- 以及分析过程中生成的中间目录：`cab_extract/`、`decoded_payloads/` 等

### 1.2 目录B
`comain_ev2f79`

包含文件：
- `ev2f79.exe`
- `dxyvnb.ti`
- `ntrin.er`
- `otrm.oi`
- `yinma.vc`
- 以及分析过程中生成的中间目录：`decoded_payloads/`、`res_dump/`

---

## 2. 分析过程（方法与证据链）

1. 文件清点与基础取证
- 列出目录结构与文件大小/时间戳。
- 计算关键样本 SHA256。
- 检查签名状态（主样本未签名）。

2. 容器/伪装识别
- 对 `ev2c34.exe` 进行资源与封装识别，发现 IExpress/WEXTRACT 风格封装与 CAB 载荷。
- 对随机扩展名文件（`.ou/.pt/.ce/.oi/.er/.vc/.ti`）检查熵、头部、可打印比例与可解码性。

3. 解码隐藏载荷
- 识别统一解码规则：XOR `0x36` + 固定偏移（`2841` 或 `3031`），可还原为 PE DLL。
- 将可还原对象导出到 `decoded_payloads` 目录进一步分析。

4. PE 静态分析
- 提取导出函数、导入 API、编译时间戳、imphash、资源字符串。
- 对 `ev2f79.exe` 额外做 IAT 引用点扫描与反汇编片段核验，确认关键 API 被真实调用而非仅导入。

5. 字符串与配置线索
- 提取 URL/域名/IP、路径、配置键名、HTTP 模板。
- 确认 `AutoPatch\config.ini` / `AutoPatch\SocketConfig.ini` / `Server%d` 等配置驱动行为。

---

## 3. 关键结果：目录A（comain_ev2c34）

## 3.1 `ev2c34.exe`
- 外层表现为自解包安装器（IExpress/CAB 风格），可见 VC++ 相关安装痕迹。
- 该文件更像“载体/投递器”，其旁路文件才是核心隐藏模块来源。

## 3.2 随机扩展文件与解码结果

| 原文件 | 解码规则 | 还原文件 | 导出函数 |
|---|---|---|---|
| `bnymir.ou` | offset 2841, XOR 0x36 | `bnymir.dll` | `AndUp` |
| `bteuns.pt` | offset 2841, XOR 0x36 | `bteuns.dll` | `Guard` |
| `cmrsk.ce`  | offset 2841, XOR 0x36 | `cmrsk.dll`  | `CreateEnv` |
| `fhkan.oi`  | offset 3031, XOR 0x36 | `fhkan.dll`  | `AndStop` |

## 3.3 能力点（从导入/API与字符串推断）
- `fhkan.dll`：
  - 进程枚举/访问/终止：`CreateToolhelp32Snapshot`、`Process32First/Next`、`OpenProcess`、`TerminateProcess`
  - 文件操作：`CopyFileA`、`CreateFileA`、`ReadFile`、`WriteFile`
  - 互斥体与存在性控制：`OpenMutexA`
- `bteuns.dll`：出现大量 socket errno 文本（可能包含网络模块静态库痕迹），并含 `Protect.dll` 字符串。
- `bnymir.dll` / `cmrsk.dll`：导入较精简，但含可疑模块名（如 `upline.dll`、`CreateUandE.dll`）。
- 多个模块含 `IsDebuggerPresent`，存在反调试倾向。

---

## 4. 关键结果：目录B（comain_ev2f79）

## 4.1 `ev2f79.exe`（重点）

基础信息：
- SHA256: `8EB83321D15C103AD838A5633897C43805EF0B4607B0EE96789D82A50CD63607`
- x86 PE，时间戳约 `2006-06-26T04:54:02Z`
- 签名：`NotSigned`
- 版本资源：`AutoPatch Tqdigital APP` / `OriginalFilename=AutoPatch.EXE`

配置与行为线索：
- 配置读取（已确认调用点）：
  - `GetPrivateProfileStringA` / `GetPrivateProfileIntA`
  - 文件：`AutoPatch\config.ini`、`AutoPatch\SocketConfig.ini`
  - 键：`Server`、`Server%d`、`Default_Mode`、`QLinkTimeOut`、`DLinkTimeOut` 等
- 网络通信：
  - 导入并经 thunk 调用 `WSAStartup/socket/connect/send/recv/gethostbyname/inet_addr`
  - 含 HTTP 拼接模板：`GET /%s HTTP/1.1`、`Host: %s`、旧版 `User-Agent`
- 本地更新/文件轨迹：
  - `AutoPatch\update\`
  - `AutoPatch\Update.log`
  - `AutoPatch\delete.dat`
  - `AutoPatch\preloadversion.dat`
  - `AutoPatch\resversion.dat`
  - `AutoPatch\ResUpdate.dat`
- 进程启动：
  - `CreateProcessA` 调用已确认
  - 相关字符串：`update.exe`、`Conquer.exe`
- 注册表操作：
  - `RegOpenKeyExA` / `RegCreateKeyExA` / `RegSetValueExA` 调用已确认
  - 出现 `software` 路径字符串
- 其他：
  - `SetWindowsHookExA` 存在且有调用点（参数形态为消息类 hook，非直接证实键盘记录）

额外字符串 IOC：
- `www.91.com`

## 4.2 随机扩展文件与解码结果

| 原文件 | 解码规则 | 还原文件 | 导出函数 |
|---|---|---|---|
| `ntrin.er` | offset 2841, XOR 0x36 | `ntrin.dll` | `ER` |
| `yinma.vc` | offset 2841, XOR 0x36 | `yinma.dll` | `VC` |
| `otrm.oi`  | offset 3031, XOR 0x36 | `otrm.dll`  | `SetIoC` |

## 4.3 `dxyvnb.ti`
- 非PE，体积约 57KB，高熵（约 7.59），更像加密/压缩配置块或密钥材料。
- 未在当前静态条件下直接还原出可执行体头。

## 4.4 目录B模块能力点
- `otrm.dll`（能力最强之一）：
  - 权限与令牌：`OpenProcessToken`、`AdjustTokenPrivileges`、`LookupPrivilegeValueW`
  - 服务控制：`OpenSCManagerA`、`OpenServiceA`、`QueryServiceStatusEx`、`StartServiceA`、`ChangeServiceConfigA`
  - 进程枚举/访问/终止：`CreateToolhelp32Snapshot`、`Process32FirstW/NextW`、`OpenProcess`、`TerminateProcess`
  - 文件读写复制：`CopyFileA`、`CreateFileA`、`ReadFile`、`WriteFile`
  - 字符串含 `SetIoCompletion-7.dll`
- `ntrin.dll` / `yinma.dll`：导入较精简，但字符串指向可疑模块名：`K_Edr.dll`、`VSSVC_excute.dll`，含反调试痕迹。

---

## 5. 跨样本关联与家族特征

1. 统一的隐藏方式
- 随机扩展名文件 + 固定偏移 + XOR `0x36` 还原 DLL。

2. 模块化命名与导出
- 导出名短且功能导向（`Guard/AndStop/CreateEnv/SetIoC`），符合插件化载荷风格。

3. 功能分层明显
- `ev2f79.exe` 更像可配置更新/通信前端。
- 隐藏 DLL 负责更敏感的系统操作（进程、服务、权限、文件覆盖）。

4. 时间戳
- `ev2f79.exe` 时间戳较老（2006），而多 DLL 时间戳集中在 2026-03~2026-04，存在“旧壳+新模块”伪装可能。

---

## 6. 全部木马功能总结（能干嘛）

综合静态证据，可实现的主要能力：

1. 配置驱动的网络通信与资源请求
- 根据 INI 中的服务器条目建立连接，构造 HTTP 请求并接收响应。

2. 更新器/加载器行为
- 管理更新目录与版本/日志文件。
- 启动指定可执行文件（如 `update.exe`、`Conquer.exe`）。

3. 主机控制能力（模块DLL）
- 枚举并打开进程，必要时终止进程。
- 调整令牌权限、访问并修改服务配置、启动服务。
- 文件复制/读写/覆盖，用于投递或替换组件。

4. 隐蔽与对抗特征
- 伪装扩展名隐藏载荷。
- 反调试 API 痕迹（`IsDebuggerPresent`）。
- 模块名涉及 `Edr`/`SetIoCompletion`/`VSSVC` 等绕过或系统伪装倾向。

结论：
- 这是一组高风险、模块化木马组件，不是单纯正常更新器。
- `ev2f79.exe` 本身偏“通信+调度+更新”，真正高危操作集中在其隐藏/解码后的 DLL 模块。

---

## 7. 关键 IOC（静态）

### 7.1 重要文件哈希
- `ev2f79.exe`  
  `8EB83321D15C103AD838A5633897C43805EF0B4607B0EE96789D82A50CD63607`
- `ntrin.dll`  
  `8D796603A7E46CD93DE71D9FEBBF82AACBEA4E27EEE58E64370D847CE96BA182`
- `otrm.dll`  
  `3EC33F4FD9BB49CA5581323185398EA871E6633B1BD11BC17DBE04BDFA788B9C`
- `yinma.dll`  
  `D370EED9BA075F87E6C418269EF55E6838BE371C149CAED70342307D1A575E7D`
- `bnymir.dll`  
  `532422F8662D576F867E116E74FDEF3AC76DAAF3719E891C5AE7CC2BFAF0B1FF`
- `bteuns.dll`  
  `6C3ED72E578890B39F82354509122C369AF06BBF011BB183CE6EA0FFBD8366D2`
- `cmrsk.dll`  
  `4A3F81596395D1FB30517E622C7DFEEA71AC4545140FBF6E8015C5CC30E6DDA6`
- `fhkan.dll`  
  `4A5415E3BCAAE6C66AF756CA201FE7CE99DC1C3F1305B3EDBB055C7405EED4FC`

### 7.2 关键字符串/路径
- `AutoPatch\config.ini`
- `AutoPatch\SocketConfig.ini`
- `Server%d`
- `update.exe`
- `Conquer.exe`
- `AutoPatch\Update.log`
- `www.91.com`

---

## 8. 可信度与限制

- 可信度：高（针对“具备这些能力”这一层）
- 限制：
  - 未动态执行，无法确认真实 C2 当前可达性与运行时分支条件。
  - 个别模块的最终业务逻辑需在隔离沙箱动态验证。

---

## 9. 安全建议（仅防护，不执行样本）

1. 立即将两目录整体打包隔离，只保留只读副本用于取证。
2. 用上述 SHA256 在终端安全平台/杀软做全盘同源检索。
3. 检查主机启动项、服务、计划任务、最近创建可执行文件，与 IOC 交叉比对。
4. 若需动态分析，必须在离线快照沙箱中进行，禁止在当前生产主机执行。
