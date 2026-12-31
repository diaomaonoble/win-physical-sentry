# Win Physical Sentry 🛡️

> **Windows 10/11 远程物理哨兵守护模块**：防离家/离位期间他人物理偷翻电脑，同时让后台 AI Agent、代理、脚本与远程隧道 **100% 满血在线、绝不误伤**。

纯 Python 3.10+ 标准库实现（**零第三方依赖**、**零控制台黑窗**），原生集成硬件级 Raw Input 物理输入甄别、锁屏固守回弹、U 盘插入穿透监控、多通道实时手机告警，以及 **10 分钟未回复自动升级 BitLocker 开机前 PIN 休眠锁死**。

---

## ⚠️ 核心安全前置刚需：务必开启 BitLocker 多位数开机前 PIN（防变砖警示！）

本哨兵模块的终极防御动作（超时未确认触发 `shutdown /h` 休眠断电）**高度依赖 BitLocker 开机前 PIN（TPM + PIN）** 才能构成完整的物理防偷翻/防拆盘闭环：

* **为什么必须配“多位数开机前 PIN”，而不是纯 TPM？**
  * 仅开默认“纯 TPM”自动解锁时，电脑断电/休眠后开机无需额外验证即可进到 Windows 登录界面，且在部分硬件配置下存在冷启动/总线攻击面。
  * 开启 **TPM + 多位数增强开机 PIN（强烈建议 10 位以上数字+字母组合）** + **关闭快速启动（`HiberbootEnabled=0`）** + **禁用 S3 睡眠（强制休眠）** 后，一旦哨兵触发休眠断电，整块磁盘进入 XTS-AES-256 硬件锁死态——**下次上电在进入 Windows 之前就必须输入多位数开机 PIN**，物理拆盘或 PE 启动盘都无法读取任何数据！
* **🚨 生死防变砖警告（必读！）**：
  1. **设置开机 PIN 前，务必先导出并多重备份 BitLocker 48 位恢复密钥**（建议纸质抄录 + 离线加密备份到安全设备，**切勿只存在本机硬盘里！**）。
  2. **务必牢记并安全保存你设置的多位数开机 PIN！** 忘记 PIN 且丢失 48 位恢复密钥将导致磁盘数据**永久不可逆加密（等同“变砖”无法进系统/无法导出资料）**！
  3. 确保系统盘（C 盘）长期保留 **≥ 15 GB** 可用空间，且未关闭休眠（`powercfg /h on`），否则休眠镜像 `hiberfil.sys` 无法写入。
  4. 升级主板 BIOS/固件前务必先在 Windows 中**暂停 BitLocker 保护**，防止 TPM 度量值变化触发 48 位恢复密钥校验。

---

## ✨ 核心特性与设计哲学

### 1. 为什么用「毫秒锁屏 + 熄屏」替代直接休眠？
* 如果后台正在跑 AI Agent、本地服务、代理、脚本或远程控台，直接休眠会瞬间断网失联。
* 哨兵平时只使用 **`LockWorkStation()` 安全锁屏 + 强制熄屏**：现场人不输密码看不到桌面，而后台所有 CLI / API / MCP / 隧道服务继续正常运行。
* **只有真的发生物理入侵告警，且你在设定时间（默认 10 分钟）内未回复确认安全时**，才自动执行 BitLocker 级强制休眠断电！

### 2. 如何 100% 区分「真人碰电脑」vs「后台 AI 模拟鼠标」？
* 基于 Win32 **Raw Input API（`WM_INPUT` + `RIDEV_INPUTSINK`）** 在后台无焦点监听硬件原始流：
  * **软件/AI 注入（`SendInput`、`pyautogui`、自动化脚本）**：内核 `hDevice == 0`，哨兵 **100% 直接放行忽略**，绝不误伤后台 AI！
  * **虚拟 HID 驱动**：按配置排除 `HID#HIDCLASS`、`ROOT#`、`RDP_`、`TERMINAL` 等虚拟输入源。
  * **滑动窗口防抖滤波**：默认 2 秒内物理鼠标/触控板累计位移 `≥ 40 px` 或产生真实物理按键才触发，彻底过滤桌面微震和光电飘移。

### 3. 两档实战模式
| 模式 | 名称 | 适用场景 | 触发行为 |
| :--- | :--- | :--- | :--- |
| **`OFF`** | 撤防待命（开机默认） | 本人在电脑前正常办公 | 不报警、不锁屏，随时可远程一键切入布防 |
| **`A`** | 静默守望模式 | 暂时不想锁屏（如有前台 GUI 自动化） | 检测到物理鼠键移动/按键/插 U 盘 → **< 50ms 瞬时锁屏熄屏 + 告警 + 启动 10 分钟倒计时** |
| **`B`** | 锁屏固守模式（推荐出门用） | 人已离开，安全最高优先 | 立即先锁屏熄屏；锁屏期间持续监听物理鼠键、U 盘插入与异常解锁；**若被解锁立刻每秒强制回锁**并启动 10 分钟 BitLocker 死锁倒计时 |

### 4. v2.0 铁幕物理攻防（防等待确认的 10 分钟内被已知 4 位密码解锁）
* **250ms 高频黑屏压制**：告警倒计时期间每 250ms 持续发送 `SC_MONITORPOWER=2` 并在 `Display 0→1` 时 0ms 反手重熄屏，让现场对手根本看不清密码框。
* **0 像素全屏纯黑铁幕**：进入档位 B 或告警后，在 `Default` 桌面预先拉起不可 `Alt+F4` 关闭的全屏置顶纯黑遮罩窗；即使入侵者偷窥知道了 4 位 Windows 登录 PIN 并盲打解锁，进入桌面第 0 毫秒也只看到纯黑铁幕（0 像素泄露）并在 <100ms 内被强制踢回锁屏。
* **4 位密码攻破 60 秒极速熔断**：档位 B 未撤防状态下的异常解锁强制无视冷静期，自动将倒计时压缩至 **60 秒**直入 BitLocker 多位数开机前 PIN 休眠锁死！
* **清晰双确认语义**：`ack`（仅确认安全、取消倒计时但继续保持警戒）与 `ack_disarm`（确认已回家、同步取消倒计时与撤防并撤除纯黑铁幕）。

### 5. 多通道实时告警 & 防篡改加固
* **零依赖通知渠道**（[src/notifiers.py](src/notifiers.py)）：原生支持 **Telegram Bot（支持直接回复 `安全`/`1` 自动消警）**、**Bark（iOS 强提醒）**、**企业微信 / 钉钉 / 飞书 / Discord / Slack Webhook**、**ntfy**。
* **红队实战加固**（详见 [SECURITY.md](SECURITY.md)）：
  * 本地控制指令强校验 `.control_token`（常量时间 `hmac.compare_digest`），防同机低权限进程伪造 `disarm` 绕过；
  * 拒收符号链接 / NTFS Junction 替换 `command.json` 与 `state.json`，限制命令载荷 `≤ 8 KB`；
  * 修复 64 位 Windows `WTSINFOEXW` 8 字节对齐错位坑（精确读取 offset 16 `SessionFlags`）；
  * 修复休眠唤醒墙钟跳变误触发 `shutdown /s` 关机坑（耗时 ≥ 25s 自动判定休眠已成功并苏醒）。

---

## 🚀 快速开始（Windows 10 / 11）

### 1. 准备环境与配置
需要 Windows 10/11 + Python 3.10+（无需 `pip install` 任何包）：

```powershell
git clone https://github.com/diaomaonoble/win-physical-sentry.git
cd win-physical-sentry
copy config.example.json config.json
```

编辑 `config.json`，按需启用至少一种告警渠道（如 Telegram / Bark / 飞书 / 企业微信 Webhook）。

### 2. 运行宿主机安全体检（检查 BitLocker PIN、休眠与物理设备）
```powershell
python src\sentry_ctl.py doctor
```

### 3. 安装零黑窗开机自启并启动守护
```powershell
python scripts\install_autostart.py
wscript.exe start_sentry.vbs
```
> 安装脚本会自动校验所选 `pythonw.exe` 的 PE Subsystem == `2`（真 GUI 程序），拒绝会闪黑框的假 `pythonw` 包装器，并通过 UTF-16LE `.vbs(0)` 写入用户 `Startup` 目录。

### 4. 常用控制命令
```powershell
python src\sentry_ctl.py status       # 查看实时心跳、锁屏态与最近事件
python src\sentry_ctl.py arm_b        # 出门：开启档位 B（立即锁屏熄屏 + 固守）
python src\sentry_ctl.py arm_a        # 开启档位 A（不先锁屏，触碰即锁）
python src\sentry_ctl.py ack          # 仅确认安全：取消倒计时，但继续保持档位 B 警戒
python src\sentry_ctl.py ack_disarm   # 已回家：取消倒计时并一键撤防（同步撤除全屏黑幕）
python src\sentry_ctl.py disarm       # 回家：一键撤防（切回 OFF）
python src\sentry_ctl.py test_alarm   # 演练告警通道（dry-run，不会真休眠）
```

---

## 🧪 运行防御性红队安全测试套件

```powershell
python -m unittest discover -s tests -v
```

包含 10 项自动化对抗与回归验证（含 RT-10 密码攻破 60s 极速熔断与黑幕撤防）（命令篡改/DoS、低权进程伪造撤防、1000 次 AI `SendInput`/虚拟 HID 误报压测、慢速鼠标潜行、休眠唤醒墙钟跳变回归、64 位 `WTSINFOEXW` 字节对齐回归、SSRF/密钥脱敏、符号链接替换拦截）。

---

## 📄 许可协议

[MIT License](LICENSE)
