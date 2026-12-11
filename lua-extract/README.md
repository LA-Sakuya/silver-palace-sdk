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

**需要先拿到这个游戏编译进 exe 里的 AES-256 密钥**,才能往下走。这是独立的一块逆向工作,常见思路
(没有去做,列出来供后续决定要不要单独开一条线):

1. 游戏对称加密的 key 通常是一个 32 字节的 `static const` 数组,编译进二进制,可以在
   `SilverPalaceClient-Win64-ShippingBase.dll`(或者真正的引擎代码所在的那个文件,如果
   Base.dll 只是 stub)里按高熵 32 字节块扫描,配合调用 `FAES::DecryptData`/
   `FEncryptionKey` 相关符号的位置做交叉定位——前提是能找到符号或者特征码,这个 dll 目前搜不到
   任何 lua/加密相关符号,可能需要先确认真正的代码在哪个文件里
2. 或者用现成工具(比如 UnrealPakViewer、FModel、retoc 这类支持手动输入/暴力搜索 AES key 的
   pak 查看器)——还没评估,需要先确认这些工具支持 pak version 11 + legacy 格式(不是所有工具都
   覆盖这么新的版本),而且这类工具本身要从 GitHub 官方 release 下载,下载前应该跟 Sakuya 确认一次
   具体选哪个,不在这次任务范围内擅自下载
3. 如果拿到 key,legacy pak(没有 utoc/ucas 的这种)用 Python 自己写解密+解包脚本就行,格式比
   IoStore 简单很多,不需要依赖第三方工具

## 本次任务范围内做完的事

- 确认了 Lua 脚本的落点(`pakchunk0_ScriptRelease-WindowsClient.pak` + 增量热更包)
- 确认了卡点是 AES key,不是格式本身难解析
- 没有下载/运行任何第三方工具,没有尝试暴力破解或猜测 key
