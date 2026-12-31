# Full 复合运行时镜像（`profiles/full`）

[English](README.md) | 简体中文

可选单容器复合形态，在同一个加固容器内整合 **Coding**、**Browser（`Chromium` CDP）** 与 **Desktop X11（`Xvnc` + `XFCE`）**，并预置 `/mnt/user-data/{workspace,uploads,outputs}` 与 `/mnt/projected` 目录。

## 快速构建

```bash
docker build -t sandbox/full:local profiles/full
```

## 内置组件

- **编码与文档栈**：Python 3（`Pillow`、`Matplotlib`、`pandas`、`openpyxl`、`pypdf`、`uv`）、Node.js、Git、Bash、`ripgrep`、`jq`、`unzip`
- **浏览器栈**：加固 `Chromium`，支持容器回环 CDP（`9222`）
- **桌面与实时观看**：`Xvnc`、`XFCE`、`xdotool`（`product-desktop.v1` 持久化 stdin 键鼠派发）、`x11-xserver-utils`（`xsetroot`、`xrandr`）、`socat` + `FFmpeg`（原生 CDP 推流与 X11 采集）及 `fonts-wqy-zenhei`（中文字体）

## 与重型 All-in-One 镜像的设计差异

- **更轻量的体积与内存**：主动剔除 VS Code Server 与 Jupyter，避免数 GB 镜像与常驻内存开销。如无需 GUI Chromium 或 X11/RFB 桌面，推荐使用 [`profiles/coding-data/`](../coding-data/image/README.md)（Debian/glibc 数据/文档栈）或 [`profiles/coding-dev/`](../coding-dev/image/README.md)（Alpine CLI 底座）。
- **生产级安全基线**：非 root `1000:1000` 运行，兼容只读根文件系统（`512 MiB` 可写 `/tmp` + `64 MiB` `/mnt/projected` tmpfs），配套 `profiles/browser/image/chromium-seccomp.json`，无需 `seccomp=unconfined`。
- **适用场景**：适合单机开发与交互式浏览器/桌面场景；高密度多租户集群推荐使用 **Composable Workspace 动态槽位**（`coding` 常驻 + 按需懒加载 `browser`/`desktop` 零拷贝共享工作区）。

## 运行时环境变量

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `FULL_ENABLE_X11` | `0` | 启动 `Xvnc :99` 与 `XFCE`。低 CPU 观看推荐原生 RFB。 |
| `FULL_SCREEN` | `1920x1080` | `Xvnc` 分辨率（兼容带色深后缀的旧格式如 `1920x1080x24`）。 |
| `FULL_ENABLE_CDP` | `0` | 在容器回环端口 `9222` 开启 CDP（启用 X11 时为可见 Chromium，否则使用 `headless-shell`）。 |
| `FULL_BROWSER_WINDOW_SIZE` | `1280,720` | 仅无头模式生效，透传给 `--window-size`。 |
