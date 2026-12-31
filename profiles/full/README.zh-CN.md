# Full 复合运行时镜像（`profiles/full`）

[English](README.md) | 简体中文

可选的单容器复合形态，在同一个加固容器内同时提供 **Coding（Python 3（Pillow、Matplotlib、pandas、openpyxl、pypdf、`uv`）、Node.js、Git、Bash、`ripgrep`、`jq`、`unzip`）**、**Browser（`Chromium` CDP）** 与 **Desktop X11（`Xvnc`、`XFCE`、`xdotool`、`x11-xserver-utils`、`FFmpeg`、`fonts-wqy-zenhei`）**，并预置标准 `/mnt/user-data/{workspace,uploads,outputs}` 与 `/mnt/projected` 目录结构。

## 与重型 All-in-One 沙箱镜像的设计差异

- **更轻量的体积与内存占用**：主动剔除 VS Code Server 与 Jupyter 等重型常驻服务，避免动辄数 GB 镜像体积与闲置内存消耗。如无需 GUI Chromium 或 X11/RFB 实时桌面，推荐使用 [`profiles/coding-data/`](../coding-data/image/README.md)（Debian/glibc 数据与文档工具链）或 [`profiles/coding-dev/`](../coding-dev/image/README.md)（Alpine 轻量 CLI 底座）。
- **保留生产级安全基线**：默认严格以非 root `1000:1000` 运行，兼容只读根文件系统（`512 MiB` 可写 `/tmp` 承载 XDG/XFCE/VNC/Chrome 状态，外加 `64 MiB` `/mnt/projected` tmpfs），配套仓库定制的 `profiles/browser/image/chromium-seccomp.json`，无需降级为 `seccomp=unconfined`。
- **开箱即用的实时观看与接管能力**：预装 `xdotool`（供 `product-desktop.v1` 持久化 stdin 毫秒级键鼠派发）、`x11-xserver-utils`（`xsetroot` 标准箭头光标与深色背景、`xrandr` 分辨率查询）、`socat` + `ffmpeg`（供原生 CDP 推流与 X11 采集），以及 `fonts-wqy-zenhei`（中文字体渲染）。
- **适用场景**：适合单机开发、简化单容器部署或快速验证；在高密度多租户生产集群中，推荐优先使用 **Composable Workspace 动态槽位**模式（`coding` 常驻 + 按需懒加载 `browser`/`desktop` 槽位，共享同一个 Workspace 卷实现零拷贝）。

## 运行时环境变量

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `FULL_ENABLE_X11` | `0` | 启动 Xvnc :99 和 XFCE。低 CPU 观看推荐原生 RFB。 |
| `FULL_SCREEN` | `1920x1080` | Xvnc 分辨率，兼容带色深后缀的旧格式，如 `1920x1080x24`。 |
| `FULL_ENABLE_CDP` | `0` | 在容器回环端口 9222 开启 CDP。启用 X11 时控制共享桌面的有头 Chromium，关闭 X11 时使用 headless-shell。 |
| `FULL_BROWSER_WINDOW_SIZE` | `1280,720` | 仅无头模式使用，透传给 `--window-size`。 |

## 本地构建

```bash
docker build -t sandbox/full:local profiles/full
```
