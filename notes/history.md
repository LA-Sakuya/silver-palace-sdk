# 过程记录

目标:白银之城(UE5.4.1,国际服)的运行时 SDK dump,不碰服务端校验。

## 尝试 1:Cabbird 的 manual map,`CreateRemoteThread` 投递 —— 失败,被实时检测

用 `F:\Shirayuki_Idea\Azur\Cabbird` 的 `cabbird_inject`(`ManualMapRuntimeCore`,见
`src/launcher/manual_map.cpp`)手动映射一个满足 `CabbirdStart`/`CabbirdManualMapCxxThrow` ABI 的壳
DLL,内部再 `LoadLibraryW` 真正的 `Dumper-7.dll`。

- `OpenProcess` 一开始被拒(`win32=5`),提权后能过
- 映射本身成功(`remote_image=0x724a0000`),但 bootstrap 线程立刻被杀:
  `exit=3735929054`(`0xDEADC0DE`)
- 排查:当时 `ACE-BASE`/`ACE-ADVT`(腾讯 ACE)两个驱动都是 `STOPPED`,不是内核层拦的。`driverquery`/
  `sc query` 确认过。结论是用户态自保护——大概率是 `SilverPalaceMonitorGlobal` 这个进程在扫自己
  进程里每个线程的起始地址,发现一个不在任何已加载模块范围内的线程就杀,这是最经典、不需要驱动的
  反注入检测,`CreateRemoteThread` 到手动映射出来的内存必然踩这个

## 尝试 2:异环(Endfield)的 `dwmapi.dll` 代理手法照搬 —— 失败,从根上就不适用

把 `E:\Anomaly\dwmapi.dll`(Anomaly 对异环那套工具里的代理 DLL,正常转发 `Dwm*` 导出,内部
`CreateThread` 再 `LoadLibraryW("Anomaly.Core.dll")`)原样复制过来,写了个导出 `AnomalyStart` 的壳
放到白银之城的 `Binaries\Win64\` 下顶替系统 `dwmapi.dll`。

- 游戏重启、到弹窗,标记文件、`Dumper-7` 输出全都没有动静
- 查了白银之城三个 exe/关键 dll 的静态导入表:`SilverPalaceClient.exe`(外层壳)只有
  `KERNEL32/USER32/ADVAPI32/SHELL32/SHLWAPI/VERSION`;`SilverPalaceClient-Win64-ShippingBase.dll`
  (真正引擎)**只静态导入 `kernel32.dll`**,其余(包括 d3d11/dxgi)全是运行时 `LoadLibraryW` 动态
  加载,而且这个 34MB 的 Base.dll 里连 `d3d11`/`dxgi` 字符串都搜不到——说明它本身只是一层
  stub/loader,真正的引擎代码在别处(可能运行时解包/解密出来,这类反篡改在这游戏上确认是认真做了的)
- 结论:异环和白银之城是两套完全不同的引擎配置,`dwmapi.dll` 对异环管用纯粹是因为异环那边真的会
  调 DWM API,白银之城不一定调,瞎猜命中率太低,这条路线本身的方法论(代理一个会被加载的系统 DLL)
  没问题,但具体选哪个 DLL 得针对白银之城重新验证(本项目目前没走这条路验证完,改用了尝试 3)

## 尝试 3:Anomaly 上游的线程劫持投递 —— 成功

Sakuya 指出 [LA-Sakuya/Anomaly](https://github.com/LA-Sakuya/Anomaly)(异环那套工具的框架源码,
LA-Sakuya 这个仓库是 fork,非原创上游)本身就带了尝试 1 那个检测的解法:`ManualMapDelivery::ThreadHijack`
(`include/anomaly/launcher/manual_map.hpp`,`src/launcher/manual_map_hijack.asm`)。原理:不新建
线程,而是找一个已经停在 ntdll 系统调用 stub 里的、游戏自己的线程,把它的 `CONTEXT.Rip` 改到一段
写在同一块映射内存里的 trampoline,trampoline 保存全部寄存器、调真正的 payload、再把寄存器和栈
恢复、跳回原来该恢复的地址,线程全程的"起始地址"字段从外部看永远没变过。

步骤:
1. clone 仓库,`cmake -S ... -B ... -G "Visual Studio 17 2022" -A x64` 配置,
   `cmake --build ... --target anomaly_injector --config RelWithDebInfo` 编译出
   `anomaly-inject.exe`
2. 把 `dumper7_shim.cpp`(尝试 1 里给 Cabbird 写的那版)的 ABI 从 `CabbirdStart`/
   `CabbirdManualMapCxxThrow` 改名成 `AnomalyStart`/`AnomalyManualMapCxxThrow`(两边头文件里
   `AnomalyStartInfo`/`CabbirdStartInfo` 布局是一样的,纯改名),变成 `shim/manualmap_shim.cpp`
3. `anomaly-inject.exe --pid <shipping进程PID> --core manualmap_shim.dll --delivery hijack`,
   需要管理员权限(第一次 UAC 被取消过一次,第二次确认了才成功)
4. 结果:`error=none win32=0 runtime=0 remote_image=0x38A0000`,`message=Anomaly core attached`,
   游戏四个相关进程全部存活,标记文件落地,`C:\Dumper-7\5.4.1-0+UE5-SilverPalace\` 下出现完整
   dump

## 要点总结

- 这游戏有实时的用户态自保护,至少会测线程起始地址是否在已知模块内;ACE 驱动当时没加载,所以这条
  检测是纯用户态的,不是内核层的,提权解决不了
- 这游戏的引擎二进制把几乎所有系统 DLL 都做成运行时动态加载,真正的引擎逻辑可能不在表面上那个
  `*-ShippingBase.dll` 里,静态导入表分析对找代理锚点基本没用,瞎猜成功率低
- 线程劫持投递(劫持已有线程而不是新建线程)是目前验证过对这游戏有效的手段,`--delivery hijack`
  默认这么用；`--delivery auto` 会先试 hijack 再退回 remote-thread,没有必要用,remote-thread
  已经确认会被杀
