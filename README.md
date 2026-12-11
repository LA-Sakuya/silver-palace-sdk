# basilica

白银之城(Silver Palace,国际服/`glb_release`,UE5.4.1,引擎内部版本号 `5.4.1-0+UE5-SilverPalace`)的
运行时 SDK dump 工具链。目标是在不碰服务端校验、不影响联机其他玩家的前提下,把游戏自己的 UObject
反射信息(类、结构体、函数偏移)导出来,给后续纯本地/只读的 PvE 辅助(ESP、数据面板之类)用。

## 现状

**已跑通一次完整 dump**,结果在 `sdk/`(`CppSDK/SDK` 下按模块拆分的 `.hpp`/`.cpp`,外加
`GObjects-Dump*.txt` 和 `Mappings`)。

## 用的是什么

- 注入器:`tools/anomaly-inject.exe`,从 Sakuya 自己的上游仓库
  [LA-Sakuya/Anomaly](https://github.com/LA-Sakuya/Anomaly) 编译出来的 `anomaly_injector` target
  (这个仓库本身是给异环/Endfield 用的完整 mod 框架,这里只借用它的注入器,不借用它面向异环的那套
  `dwmapi.dll` 代理和插件)
- 载荷:[Encryqed/Dumper-7](https://github.com/Encryqed/Dumper-7) v7.1.0,放在
  `D:\Tools\Dumper-7-7.1.0\`(见该目录下 `D:\Tools\README.md` 的工具清单)
- 投递方式:`--delivery hijack`(线程劫持,不调 `CreateRemoteThread`)+ `shim/manualmap_shim.cpp`
  (满足 Anomaly manual-map 的 ABI 要求、再转发去 `LoadLibraryW` 真正的 Dumper-7.dll 的一层壳)

## 怎么重新跑一次

1. 确认 `D:\Tools\Dumper-7-7.1.0\Dumper-7.dll` 还在(README 里有 SHA256,核对一下没被替换)
2. 游戏开到还没进正式场景的阶段(弹窗/加载界面都行,带监控进程这类自保护这个阶段大概率还没完全起作用,
   实测过的"安全窗口"是停在服务器选择后的弹窗)
3. 确认 `SilverPalaceClient-Win64-Shipping.exe` 的 PID(`Get-Process | Where ProcessName -match
   SilverPalace`)
4. 需要管理员权限(`OpenProcess` 要 `SeDebugPrivilege`),跑:

   ```powershell
   .\tools\anomaly-inject.exe --pid <PID> --core "F:\JB_Testing\basilica\shim\manualmap_shim.dll" --delivery hijack
   ```

5. 输出在 `C:\Dumper-7\<引擎版本>-SilverPalace\`,跑完记得搬进这个项目(别留在 `C:\Dumper-7`/
   `D:\Tools`),参考 `sdk/` 现在的样子

详细踩坑过程、为什么不是 Cabbird 的 `CreateRemoteThread` 版 manual map、为什么不是异环那套
`dwmapi.dll` 代理,见 `notes/history.md`。

## 目录结构

```
basilica/
  tools/
    anomaly-inject.exe       Anomaly 上游编译出来的注入器(RelWithDebInfo)
    anomaly-include/         anomaly/core_api.h 等头文件,shim 编译要用
  shim/
    manualmap_shim.cpp       载荷壳,导出 AnomalyStart / AnomalyManualMapCxxThrow
    build.bat                编译脚本(需要 VS2022 BuildTools)
    manualmap_shim.dll        编译产物
  sdk/                        Dumper-7 的完整输出(本项目自己的,不是 D:\Tools 的东西)
  notes/
    history.md                每一步尝试、结果、为什么换路线
```

## 不碰的边界

- 不改服务端下发的任何数值(伤害/血量/货币/稀有度结果),不做任何会让服务端记录和本地显示
  不一致的事
- 联机副本场景下不影响其他玩家视角
