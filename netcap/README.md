# netcap

白银之城网络帧的被动观测工具骨架。**只读**——不改任何发出去的包,不回填任何收到的包,只是把已经
被游戏自己解密出来的明文原样落盘,供以后分析协议格式用。不碰服务端校验,不伪造任何数值。

## 现状:骨架能编译,hook 点还没定

`netcap_shim.cpp` 编译通过(`build.bat`,已验证),但 `recv_plaintext_target`/
`send_plaintext_target` 两个函数地址是 `nullptr`——这俩必须在游戏真的跑起来之后用调试器现场找,
静态分析这份 SDK 拿不到,原因见下面。

## 为什么 SDK 里找不到这两个函数

查了 `sdk/CppSDK/SDK/SilverNetPlugin_*`:

- `UNetForSilver`(真正的连接对象)反射出来**只有一个 0x2B8 字节的不透明 pad,零反射字段**——所有
  真实状态都是原生 C++ 成员,UE 反射系统完全看不进去
- 整个模块唯一的反射方法是 `USilverTestEventSink::OnNetEvent(const FNetConnCallBackParam&)`,
  是连接状态回调(`FNetConnCallBackParam` 字段:`ConnId`/`Code`/`EventType`/`Reason`/`Email`/
  `Phone`),**没有 buffer、没有 length 字段**,是登录态/连接态通知,不是数据通道
- 结论:发包/收包/加解密全部是纯原生 C++,一个 UFUNCTION 都没挂,Dumper-7 这条路线天生看不到
  函数名和签名

## 怎么找这两个函数(游戏跑起来之后,需要 IDA/x64dbg)

目前手上能用的唯一线索是 `ENetLinkReason` 这个枚举(`SilverNetPlugin_structs.hpp`),里面这几个
值直接对应握手/解密失败路径:

```
FrameTooShortForAead = 36
DecryptFailed        = 37
SequenceRejected     = 38
```

建议的定位顺序:

1. 在游戏二进制(`SilverPalaceClient-Win64-Shipping.exe` 或者它运行时实际展开出来的那个更大的
   引擎模块,见 `../notes/history.md` 里"这个 Base.dll 可能只是个 stub"的记录——先确认真正的引擎
   代码在哪个模块)里搜这几个枚举值被当成立即数使用的位置(`cmp eax, 37` / `mov [...], 37` 这类),
   或者搜字符串表里有没有对应的日志文本(这几个枚举名字本身很可能原样出现在崩溃日志/调试字符串里)
2. 找到设置 `Reason = DecryptFailed` 的那个分支,往上倒,AEAD 解密调用必然就在附近(失败分支和成功
   分支共享同一个"尝试解密"的调用点)
3. 解密成功分支继续往下走的那个函数,就是 `recv_plaintext_target`——把它的地址,或者更稳的做法是
   一段能定位它的字节码特征码(opcode pattern,不受 ASLR 影响,每次游戏更新后重新扫一次就行,不用
   硬编码 RVA)
4. send 方向类似,找 `UNetForSilver` 对外暴露的"发送业务消息"入口往下跟,通常在 AEAD 加密调用的
   前一步

## 验证步骤(由浅入深,不要一上来就想落盘全部流量)

1. 先只打日志,不写文件:确认 hook 装上了、调用频率看起来合理(心跳包周期性触发,业务请求跟玩家
   操作对得上),参数里的 length 数值在合理范围(几十到几千字节,不应该出现巨大或者 0)
2. 确认没有把游戏弄挂、没有触发 `../notes/history.md` 里记录过的那种实时检测(线程起始地址之类),
   这个 hook 走的也是 `--delivery hijack` 投递,理论上和 `../shim/manualmap_shim.cpp` 同样安全,
   但这是新的 hook 点,行为(尤其是频繁调用、hook 内部耗时)和一次性跑完就退出的 Dumper-7 不一样,
   不能完全类推
3. 确认稳定之后才打开落盘,先限定只抓一小段时间(比如进一次副本),别无限期挂着全量记录

## 编译

```
build.bat
```

需要 VS2022 BuildTools(`cl`/`link`),MinHook 源码已经 vendor 进 `minhook/`(从构建 Anomaly 时
CMake FetchContent 下载的那份复制过来的,没有另外下载新东西)。

## 目录

```
netcap/
  netcap_shim.cpp     hook 骨架,两个目标地址待填(FILL)
  build.bat
  minhook/            vendor 进来的 MinHook 源码(include/ + src/,含 hde64 反汇编器)
  captures/            (运行后生成)抓到的明文帧,按序号+时间戳命名
```
