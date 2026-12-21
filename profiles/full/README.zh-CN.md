# Full 复合运行时镜像（`profiles/full`）

[English](README.md) | 简体中文

可选的单容器复合形态，在同一个加固容器内同时提供 **Coding（Python 3、Node.js、Git、Bash）**、**Browser（`chromedp/headless-shell` CDP）** 与 **Desktop X11（`Xvfb`、`Openbox`、`xdotool`、`x11-xserver-utils`、`FFmpeg`、`fonts-wqy-zenhei`）**，并预置标准 `/mnt/user-data/{workspace,uploads,outputs}` 共享目录结构。

## 与重型 All-in-One 沙箱镜像的设计差异

- **更轻量的体积与内存占用**：主动剔除 VS Code Server 与 Jupyter 等重型常驻服务，避免动辄数 GB 镜像体积与闲置内存消耗。
- **保留生产级安全基线**：默认严格以非 root `1000:1000` 运行，兼容只读根文件系统（自动将 XDG 缓存/配置/运行时目录指向 `/tmp`），配套仓库定制的 `profiles/browser/image/chromium-seccomp.json`，无需降级为 `seccomp=unconfined`。
- **开箱即用的实时观看与接管能力**：预装 `xdotool`（供 `product-desktop.v1` 持久化 stdin 毫秒级键鼠派发）、`x11-xserver-utils`（`xsetroot` 标准箭头光标与深色背景、`xrandr` 分辨率查询）、`socat` + `ffmpeg`（供原生 CDP 推流与 X11 采集），以及 `fonts-wqy-zenhei`（中文字体渲染）。
- **适用场景**：适合单机开发、简化单容器部署或快速验证；在高密度多租户生产集群中，推荐优先使用 **Composable Workspace 动态槽位**模式（`coding` 常驻 + 按需懒加载 `browser`/`desktop` 槽位，共享同一个 Workspace 卷实现零拷贝）。

## 运行时环境变量

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `FULL_ENABLE_X11` | `0` | 设为 `1` 时启动 `Xvfb :99`、`xsetroot`（`left_ptr` 标准光标与 `#1e1e2e` 深色背景）及 `openbox`。 |
| `FULL_SCREEN` | `1280x720x24` | `Xvfb` 虚拟显示器分辨率与色深（如 `1920x1080x24`）。 |
| `FULL_ENABLE_CDP` | `0` | 设为 `1` 时在 `127.0.0.1:9222` 启动 `headless-shell` 并打开初始 `about:blank` 页面目标。 |
| `FULL_BROWSER_WINDOW_SIZE` | `1280,720` | 透传给 `--window-size` 的初始浏览器视口尺寸（如 `1920,1080`）。 |

## 本地构建

```bash
docker build -t sandbox/full:local profiles/full
```
