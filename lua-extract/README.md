# lua-extract

目标:定位并提取白银之城(`E:\SilverPalaceLauncherGoogle\Game\Silver Palace Google\SilverPalace\`)
背包/货币/抽卡这类业务逻辑所在的 Lua 脚本。这些逻辑在 UObject 反射里找不到(见
`F:\JB_Testing\basilica\notes\history.md` 和主对话记录),判断在 Lua 层。

## 调查结论

### 1. 找到了专门的 Lua 脚本 pak

`Content\Paks\` 下有一个单独的 `pakchunk0_ScriptRelease-WindowsClient.pak`(18.8MB,普通 legacy
pak 格式,没有配套的 `.utoc`/`.ucas`,不走 IoStore),命名里的 "ScriptRelease" 几乎可以确定就是
Lua 脚本/字节码打包出来的那个 pak。另外 `Saved\PersistentDownloadDir\Paks\Base-*-Script_Release-*\`
下还有一串增量 `ScriptRelease` 热更包(`Base-1.0.0.10` 到 `Base-1.0.0.17`),说明这游戏的 Lua 脚本
走**服务端热更新**,版本号对应游戏当前版本(当前已确认到 1.0.0.17)。

### 2. 卡点:pak 的索引和内容都是 AES 加密的

解析了 `pakchunk0_ScriptRelease-WindowsClient.pak` 的 footer(legacy pak 格式,version=11):

```
magic              0x5A6F12E1  (合法 UE pak footer)
EncryptionKeyGuid  00000000-0000-0000-0000-000000000000  (全零)
bEncryptedIndex    1  (索引确实加密了)
IndexOffset        18353137
IndexSize          130784
CompressionMethods 里能看到 "Oodle"
```

`EncryptionKeyGuid` 全零 + `bEncryptedIndex=1` 是一个特定组合:不是"没加密",是**用编译进
exe 里的默认/全局 AES-256 Key 加密**(不是按 GUID 查多把 key 的那种项目),没有这个 key,连文件索引
都解不出来,更别说拿出单个 Lua 文件的明文内容。

### 3. 找不到 Lua 绑定符号——但这不能证明没用 Lua

在 `Binaries\Win64\` 下没有独立的 Lua/xlua dll,`SilverPalaceClient-Win64-ShippingBase.dll`
里搜 `lua_`/`luaL_`/`xlua`/`LuaJIT` 全部 0 命中。**但这个 dll 本身之前就确认过是一层几乎空的
stub/loader**(只静态导入 `kernel32.dll`,34MB 体量对 UE5 引擎主体来说明显偏小,大概率是运行时
解包/解密出真正代码),所以这个结果不能说明 Lua 不存在,只能说明"看得到的这部分"没有。

## 下一步需要什么

**需要先拿到这个游戏编译进 exe 里的 AES-256 密钥**,才能往下走。

### 静态分析已经试过,走到头了(2026-12-11)

真正的引擎主体不在 `ShippingBase.dll`(那个确认只是 34MB 的空壳 stub),而是
`SilverPalaceClient-Win64-Shipping.exe` 本体(222MB)。装了 Ghidra(先 12.2 遇到一个该版本
headless 模式下 OSGi/Felix 框架的启动期 bug,无论是否带脚本都在 `BundleHost.startFramework`
处崩,跟 JDK 版本/vendor 无关,换成稳定版 **11.3.2 + JDK 21** 解决),对这个 exe 做了完整的
无头反汇编+反编译(约 82 分钟),用两条路径找 key,结果都是死胡同:

1. **AES S-box 特征码定位**:在 exe 里搜到 2 处 Rijndael S-box 表(`63 7c 77 7b f2 6b 6f c5 ...`),
   确认 AES 实现确实在这个二进制里。但 S-box 是查找表,代码里几乎总是按索引访问
   (`sbox[x]`),这种访问模式编译后不会在 S-box 地址上留下 Ghidra 能识别的直接交叉引用——
   两处都是"no xrefs recorded"。S-box 位置本身跟 key 常量也没有空间关联,这条路径查不到
   调用点,也就定位不到 key。
2. **高熵 32 字节块扫描**:在 `.rdata`/`.data` 段里找"熵接近 8、且只被 ≤2 处代码引用"的
   32 字节块(符合典型 key 常量的特征)。结果是 0 个候选。
3. **符号名搜索**(demangler 跑过,C++ 符号能还原的都还原了):搜 `aes`/`crypto`/`decrypt`/
   `rijndael`/`faes`/`pak` 等关键词,全二进制只命中一个 `isEncryptionEnabled`,看名字像第三方
   SDK(`play_pc_sdk` 之类)自己的开关函数,跟 UE 的 pak 解密无关。

根本原因:Shipping 构建把 `FAES::DecryptData` 这类小函数几乎全内联/去符号化了,静态分析找不到
一个干净的"调用点 -> key 参数"的数据流可以顺着抓。想在这个基础上继续,得直接识别内联后的 AES
轮函数指令模式本身(而不是找调用点),这是另一个量级的工作(类似写一个专门的 pattern
matcher/YARA 规则去扫编译后的 AES 核心循环),不是这次任务范围能顺手做完的。

Ghidra 工具链已经留在 `D:\Tools\Ghidra-11.3.2\`(详见 `D:\Tools\README.md`),项目文件在
`lua-extract\ghidra-project113\`,两个定位脚本 `FindAesKeyCandidates.java` /
`ListCryptoFunctions.java` 留在本目录,后续要重跑可以直接用 `-process` 对着已分析好的项目跑,
不用再等一次 82 分钟的全量分析。

### 更现实的路:动态 hook,等开服

静态这条路的天花板就是上面这些。真正可行的下一步是**运行时直接 hook 住调用解密的那个函数,
把传进去的 key 参数原样 dump 出来**——不需要先知道函数地址对应的符号名,只要能在运行时断在
"马上要做 AES 解密"那一下,前后参数直接读内存就有了。这正是 `esp/`、`netcap/` 两条线已经在
用的同一套注入链路(Anomaly 线程劫持,已验证能绕过白银之城的用户态反注入检测),不需要再造
新的投递手段,只需要:

1. 游戏开着的时候,用现成的 `tools\anomaly-inject.exe --delivery hijack` 流程挂进去
2. 在 pak 第一次被读取加载的时间点附近(游戏启动早期)挂一个宽一点的 hook 或者下断点,
   观察调用栈,找到真正做 AES block 解密的那个函数
3. 直接 dump 它的 key 参数(32 字节),写日志文件,不需要先懂这个函数叫什么

这条路现在做不了,纯粹因为游戏没开服、没法挂进去验证,跟技术难度无关。

## 重大进展:内存 dump 绕过了 AES key(2026-12-11)

游戏当时已经打开、停在登录弹窗(没开服),PID `7980`(`SilverPalaceClient-Win64-Shipping.exe`)。
用 `D:\Tools\ProcDump\procdump64.exe -ma` 对这个进程做了一次完整内存 dump(6.3GB,管理员权限,
见 `D:\Tools\README.md` 里 ProcDump 条目——`rundll32 comsvcs.dll,MiniDump ... full` 这个经典技巧
在这台机器上**不可靠**,只吐出 0.55MB 的 mini 级 dump,没拿到真内存,改用 procdump 才拿到完整的)。

对 dump 做字符串/特征码流式扫描(脚本见 `scan_dump.py` / `scan_dump2.py`,6.3GB 全量扫一遍大概
几分钟),结果:

1. **直接在内存里看到解密后的明文 Lua 源码**——`local rawget = _G.rawget`、
   `local require = _G.require`、`super_class = require(super_name)` 这些是标准的 Lua OOP 封装
   bootstrap 代码,证明游戏启动时 Lua 脚本已经完整解密并跑在内存里的 Lua VM 里了。
2. **确认用的是标准 Lua 5.4.3**(`LuaVersion: Lua 5.4.3  Copyright (C) 1994-2021 Lua.org,
   PUC-Rio`),不是 LuaJIT——标准 Lua C API,比 LuaJIT 好打交道。
3. **确认用的是 UnLua**(腾讯开源的 UE↔Lua 绑定框架),而且是**他们自己改过的一份**,塞在自己的
   插件目录里:编译时调试路径直接泄出来了——
   `Plugins\SPProject\UnLua\Source\UnLua\Private\BaseLib\LuaLib_File.cpp`、
   `...\UnLua\Public\UnLuaEx.inl`、`...\UnLua\Private\UnLuaLatentAction.cpp` 等。
   这个模块本身也被 Dumper-7 反射出来了(`sdk\CppSDK\SDK\UnLua_*.hpp/cpp`),但反射到的函数都是
   工具性的(`UUnLuaFunctionLibrary::GetScriptRootPath/HotReload/IsDebugEnable`、
   `UUnLuaManager::Override/InputAction` 等输入绑定和热重载相关),**没有反射出"执行任意 Lua
   代码"的入口**,所以没法单靠反射调用去跑脚本或读任意变量。
4. **拿到了业务脚本在 pak 里的真实目录结构**:`Content/Script/Module/CommonSub...`、
   `Content/Script/Module/MainModule...`(通过扫到的完整文件路径字符串反推,数据库/静态字符串
   引用一起扫出来了 18404 处命中,绝大多数是路径字符串,不止 Lua 相关)。

### 结论:AES key 这条路可以绕过去了

不需要破解 pak 的 AES-256 key——**脚本在运行时就已经是明文、跑在内存里的 Lua VM 里**。下一步
应该走"运行时直接跟活着的 Lua state 打交道",不是"破解静态加密"。具体思路(等开服后用现有的
Anomaly 线程劫持注入链路去做,技术上不需要新的投递手段):

1. 找到 UnLua 持有全局 `lua_State*` 的位置(他们自己的 UnLua fork 里,大概率是个全局/单例变量,
   可以在 Ghidra 里搜 `lua_newstate`/`lua_close` 的调用点反向定位,标准 Lua 5.4 的这些 C API
   函数名大概率没被完全去符号化,比 UE 自己的内联函数好找)
2. 拿到 `lua_State*` 之后,用标准 Lua 5.4 C API(`lua_getglobal`、`lua_tostring`、
   `luaL_loadstring`+`lua_pcall` 等)直接读写运行时的任意全局变量、调用任意函数——这是文档化的
   标准接口,不是靠猜结构体偏移
3. `UUnLuaFunctionLibrary::GetScriptRootPath()` 这个反射函数能直接问到热更脚本在本地磁盘的
   根目录(如果有本地 loose 文件热更的话),可以先调用这个确认有没有免解密的本地脚本目录

### 动态定位 lua_State 的两次尝试,都没成(2026-12-11)

1. **在现有 dump 里按 Lua 5.4 标准 `TString` 对象头(24 字节:`GCObject`头 + `extra`/`shrlen`/
   `hash`)反向验证字符串字面量**(`scan_tstring.py`):对 `pcall`/`xpcall`/`_G`/`type`/`error`
   等几万次字面量命中逐一检查,**0 个匹配**。说明这些字符串绝大多数是 `.rdata` 里注册函数表用的
   静态 C 字符串常量,不是堆上真正 intern 出来的 Lua 字符串对象;也可能是这份自己编译的 Lua 对
   `TString` 头的字段布局跟标准版有出入,盲猜结构体偏移这条路风险太高,没有继续深挖。
2. **装了 `cdb.exe`(Debugging Tools for Windows,通过 `winsdksetup.exe /features
   OptionId.WindowsDesktopDebuggers` 单独装的,没装整个 SDK),用 IFEO(Image File Execution
   Options,`HKLM\...\Image File Execution Options\SilverPalaceClient-Win64-Shipping.exe` 的
   `Debugger` 键)让系统在这个 exe 每次被启动器拉起来时自动用 cdb 接管**,打算在真正的初始化
   时机(`lua_State` 创建那一下)对着 Lua 版本号字符串设内存访问断点。结果:**游戏刚起来就崩了**
   (在 `ShippingBase!Ordinal1` 里对空指针写数据,access violation),大概率是这游戏对调试器
   挂载本身有检测(跟 `notes/history.md` 里记录的用户态反注入检测是同一类保护,这次是针对
   debugger-attach 生效)。断点表达式本身也写错了(cdb 的表达式解析器把模块名里的横杠当成了
   减号,`SilverPalaceClient-Win64-Shipping+0x...` 解析失败,应该写成下划线
   `SilverPalaceClient_Win64_Shipping+0x...`),但这个已经无关紧要,游戏在那之前就已经崩溃退出。
   **IFEO 这个注册表项已经清理掉了**,不会影响正常启动。

结论:这条游戏对调试器挂载(至少是 cdb/IFEO 这种接管方式)有检测,**cdb 动态定位这条路基本判死**。
后续如果还想走运行时路线,大概率得绕开"外部调试器挂载"这个检测点本身——比如回到已经验证能过
检测的 Anomaly 线程劫持注入,在**被注入的代码内部**自己做内存扫描/hook,而不是从外部挂一个
调试器上去。这是另一轮工作量,不在这次任务范围内继续展开。

### dump 文件怎么留档

`shipping_live-1.dmp`(6.3GB)留在本地 `lua-extract\` 目录下,**不进 git / 不推 GitHub**——
太大,而且是进程原始内存快照,体量不适合塞进版本控制。仓库里只保留分析脚本
(`scan_dump.py`、`scan_dump2.py`)和这份结论文档,原始 dump 文件路径记在这里,需要重新跑
扫描直接用这两个脚本配 `D:\Tools\venv\Scripts\python.exe -I` 对着它跑就行。

## 本次任务范围内做完的事

- 确认了 Lua 脚本的落点(`pakchunk0_ScriptRelease-WindowsClient.pak` + 增量热更包)
- 确认了卡点是 AES key,不是格式本身难解析
- 装了 Ghidra 11.3.2,对真正的引擎主体(`SilverPalaceClient-Win64-Shipping.exe`,222MB)做了
  完整静态分析,确认了静态找 key 这条路走不通(S-box 无直接 xref、高熵扫描 0 候选、符号名搜索
  只命中一个无关函数),原因是 Shipping 构建把加密相关函数内联/去符号化了
  - 没有下载/运行任何第三方 pak 查看器工具,没有尝试暴力破解或猜测 key
- 结论:下一步只能等游戏开服后用动态 hook 直接 dump key,这是现有 esp/netcap 注入链路的
  自然延伸,不需要额外的投递技术
