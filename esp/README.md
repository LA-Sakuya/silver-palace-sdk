# esp — 伤害/血量只读观测

状态:**编译通过,未经实机验证**(游戏当前没开服,没法挂上去跑)。两个 hook 目标地址
(`g_on_taken_damage_target`、`g_get_attribute_value_target`)都是 `nullptr` 占位——代码故意写成
目标为空就直接跳过挂钩(`InstallHook` 对 `nullptr` 直接返回 false),不会去 hook 地址 0。

## 要做什么

只读记录每次本地命中判定的 `FSPHotfixDamageContext`(`ActualDamage`/`bCritical`/`Causer`/
`DefenseOwner`),外加命中目标当时的 HP/MaxHP,写到 `damage_esp_log.txt`。不改任何值,不调用
任何 Set 方法,不碰发包逻辑。

## 等游戏能跑起来之后要做的事(按顺序)

1. **定位真实地址**,填 `g_on_taken_damage_target`、`g_get_attribute_value_target`:
   - 拿 `../sdk/CppSDK/SDK/Mappings`(或 `IDAMappings`)里 `USPHotfixComponentBase::
     OnTakenDamageExecutePre` 和 `USPBluePrintComponentBase::GetAttributeValue` 对应的符号,
     到 IDA/Ghidra 里按名字找函数起始地址(Dumper-7 的 mapping 文件就是给这个用的)
   - 或者直接动态验证:先用 `tools/anomaly-inject.exe --delivery hijack` 挂一个只打日志、不
     hook 任何东西的空壳,确认线程劫持投递这条路对这次游戏版本还有效(自保护机制可能随版本更新
     改变检测方式,不能假设上次成功这次还一样)
   - 两个函数是不是 virtual、`self` 指针怎么拿(如果是 UFUNCTION 可能走 `UObject::
     ProcessEvent` 而不是裸函数调用),这些在静态 SDK 里看不出来,必须实机确认
2. 先只打印日志,**不要一上来就假设数值对的上**——人工操作游戏里被打一下,对照屏幕上显示的伤害数字
   和 `damage_esp_log.txt` 里记的 `actual_damage` 是否一致,一致了才说明 hook 点找对了
3. HP/MaxHp 那段同理,先确认跟角色状态栏显示的血量能对上
4. 字段偏移(`FSPHotfixDamageContext` 里 `ActualDamage@0x38`/`bCritical@0x29` 这些)来自
   Dumper-7 的静态 dump,理论上可信,但如果读出来的值是明显的乱码/NaN,先怀疑是偏移算错或者结构体
   里漏了某个字段导致后面全部错位,不要怀疑游戏的数据本身

## 编译

```powershell
.\build.bat
```

产物 `damage_esp_shim.dll`,用法同 `../shim/manualmap_shim.dll`:

```powershell
..\tools\anomaly-inject.exe --pid <Shipping进程PID> --core "F:\JB_Testing\basilica\esp\damage_esp_shim.dll" --delivery hijack
```

需要管理员权限(`SeDebugPrivilege`)。

## third_party/minhook

从 [TsudaKageyu/minhook](https://github.com/TsudaKageyu/minhook) 的源码(通过 Anomaly 仓库的
CMake FetchContent 间接拉取,原始缓存在系统临时目录,这里只保留了 `include/`/`src/` 源码树,
没有保留版本号元数据——下次升级直接从官方仓库重新拉一份替换即可)。
