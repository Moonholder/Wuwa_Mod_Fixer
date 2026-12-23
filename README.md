<h1 align="center">🌊 Wuwa Mod Fixer</h1>

<p align="center">
  <b>一个用于修复由于游戏更新导致的模组失效等问题的工具。</b>
</p>

<p align="center">
  <a href="https://github.com/Moonholder/Wuwa_Mod_Fixer/releases/latest"><img src="https://img.shields.io/github/v/release/Moonholder/Wuwa_Mod_Fixer?color=blue&label=Latest" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL_3.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey" alt="Platform">
  <img src="https://img.shields.io/badge/Rust-2024%20Edition-orange?logo=rust&logoColor=white" alt="Rust">
</p>

<p align="center">
  <a href="README_en.md">English Readme</a> | 中文说明
</p>

<p align="center">
  <a href="https://ko-fi.com/moonholder"><img src="https://img.shields.io/badge/Ko--fi-Support-F16061?logo=ko-fi&logoColor=white" alt="Ko-fi"></a>
  <a href="https://support.jix.de5.net"><img src="https://img.shields.io/badge/WeChat-赞助支持-07C160?logo=wechat&logoColor=white" alt="WeChat Pay"></a>
</p>

---

## 📖 使用方法

前往 [发布页](https://github.com/Moonholder/Wuwa_Mod_Fixer/releases/latest) 下载适合的可执行文件：
- **`Wuwa_Mod_Fixer`**（推荐大多数用户）：图形界面版本，双击打开，选择或拖入 Mod 文件夹，点击“开始修复”即可。同时也支持通过命令行参数直接调用。
- **`wuwa-mod-cli`**：轻量无界面的独立纯命令行版本，适合习惯终端操作或集成到第三方自动化工具的用户。

### ✨ 主要功能
- **dHash Filter 自动转换（默认开启）**：自动将旧版贴图 Hash、硬编码 `ps-t` 槽位及旧版 RabbitFX 纹理替换迁移至基于视觉指纹（dHash）的 Filter 匹配体系，跨版本/画质/LOD 自动适配（推荐最新版 XXMI，最低 v1.3.3+）。
- **ModPackage 跨文件修复**：支持同级命名空间合包、多骨架界面 dHash 继承、状态触发与倒计时迁移、ShapeKey 批次参数与骨骼顶点组（VG）重映射。
- **WWMI 模组编辑工作台**：支持代码 / 可视化 / Diff 视图、3DMigoto/XXMI 语法诊断、一键快速修复与快捷键录制。
- **统一回滚管理**：修复前自动创建 `.BAK` 备份，支持按备份文件树查看与还原单个或批量模组包。
- **只读预览与校验**：支持 `--dry-run` 无损预览与 `--verify` 静态结构及 dHash 生命周期校验。
- **跨平台与双模式**：支持 Windows 与 Linux，提供图形界面、交互式控制台向导与纯命令行调用。

### 🚀 命令行参数
程序支持以下启动参数（桌面版与纯命令行版通用）：

| 参数 | 说明 |
| :--- | :--- |
| `--path <DIR>` | **指定 Mod 文件夹路径**。传入此参数直接开始修复、校验或回滚。 |
| `--cli` | 显式进入控制台交互模式（对于桌面版）。 |
| `--dhash` | 显式确保开启 dHash 新版体系转换（默认已开启）。 |
| `--no-dhash` | 关闭 dHash 转换，回退至传统 Hash 替换模式。 |
| `--dry-run` | 仅预览修复结果，不修改磁盘文件也不创建 `.BAK` 备份。 |
| `--verify` | 只读静态校验 INI 结构与 dHash 生命周期不变量。 |
| `--rendering-33` | 启用「Rendering 3.3 管线修复」。 |
| `--stable-texture` | 启用「应用稳定纹理」（与 `--derived-hashes` 互斥）。 |
| `--derived-hashes` | 启用「补全贴图状态」（与 `--stable-texture` 互斥）。 |
| `--aemeath-mech` | 启用「修复爱弥斯机兵形态」。 |
| `--aero-fix <1\|2>` | 启用「女漂-风主形态眼部修复」。`1` = TexCoord 覆盖, `2` = 贴图镜像反转。 |
| `--rollback` | **回滚最近一次修复**（与修复选项互斥）。 |
| `--package <DIR>` | 仅回滚单个模组包子目录（需配合 `--rollback` 使用）。 |
| `--config <FILE>` | **指定配置文件路径**，优先读取该 `config.json`，并跳过远程配置获取。 |
| `--online` | 联网获取最新配置。 |
| `--format <text\|json>` | 输出格式。默认为 `text`，传 `json` 可输出逐行 NDJSON 事件流，方便第三方工具集成。 |
| `--slot-overlap <MODE>` | 歧义槽位重叠处理策略：`ask`（默认，结束时询问）、`shift`、`keep`、`skip`。 |

**示例：**
```bash
# 以控制台交互模式运行
./wuwa-mod-cli
# 或桌面版：
./Wuwa_Mod_Fixer --cli

# 一键修复指定 Mod（默认开启 dHash 转换）
./wuwa-mod-cli --path "D:\Mods\MyMod"

# 仅预览修复结果（不改文件、不建备份）
./wuwa-mod-cli --path "D:\Mods\MyMod" --dry-run

# 只读校验 INI 结构与 dHash 不变量
./wuwa-mod-cli --path "D:\Mods\MyMod" --verify

# 关闭 dHash 转换，使用传统模式修复
./wuwa-mod-cli --path "D:\Mods\MyMod" --no-dhash --derived-hashes --online

# 一键修复 + 使用指定配置文件
./wuwa-mod-cli --path "D:\Mods\MyMod" --config "D:\Configs\config.json"

# 回滚最近一次修复（或指定单个模组包）
./wuwa-mod-cli --path "D:\Mods\MyMod" --rollback
./wuwa-mod-cli --path "D:\Mods\MyMod" --rollback --package "MyPackage"

# 输出 JSON 格式流式进度（第三方工具集成）
./wuwa-mod-cli --path "D:\Mods\MyMod" --format json
```

### 🛠️ 开发与打包
确保你已安装 [Rust](https://rustup.rs/) 环境以及 [Node.js](https://nodejs.org/) (推荐 20.x 及以上版本)。

#### 安装依赖
```bash
npm install
npm install --prefix src-ui
```

#### 本地运行
```bash
npm run tauri dev
```

#### 编译打包
```bash
# 编译打包图形界面桌面端 (Windows / Linux)
npm run tauri build

# 编译独立纯命令行版本
cargo build --release -p wuwa-mod-cli
```
对于 Linux 系统，打包桌面版前需确保安装了 Tauri 相关的系统依赖，如 `libwebkit2gtk-4.1-dev`, `build-essential`, `curl`, `wget`, `file`, `libssl-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev` 等。

---

## Sponsors

<table>
  <tr>
    <td align="center" width="64px">
      <a href="https://signpath.org">
        <img src="https://avatars.githubusercontent.com/u/34448643?s=48&v=4" width="24" alt="SignPath">
      </a>
    </td>
    <td>
      Free code signing on Windows provided by <a href="https://signpath.io">SignPath.io</a>, certificate by <a href="https://signpath.org">SignPath Foundation</a>
    </td>
  </tr>
</table>
