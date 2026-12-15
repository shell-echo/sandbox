# Full 复合运行时镜像（`profiles/full`）

[English](README.md) | 简体中文

可选的单容器复合形态，在同一个加固容器内同时提供 **Coding（Python 3、Node.js、Git、Bash）**、**Browser（`chromedp/headless-shell` CDP）** 与 **Desktop X11（`Xvfb`、`Openbox`、`FFmpeg`）**，并预置标准 `/mnt/user-data/{workspace,uploads,outputs}` 共享目录结构。

## 与重型 All-in-One 沙箱镜像的设计差异

- **更轻量的体积与内存占用**：主动剔除 VS Code Server 与 Jupyter 等重型常驻服务，避免动辄数 GB 镜像体积与闲置内存消耗。
- **保留生产级安全基线**：默认严格以非 root `1000:1000` 运行，配套仓库定制的 `profiles/browser/image/chromium-seccomp.json`，无需降级为 `seccomp=unconfined`。
- **适用场景**：适合单机开发、简化单容器部署或快速验证；在高密度多租户生产集群中，推荐优先使用 **Composable Workspace 动态槽位**模式（`coding` 常驻 + 按需懒加载 `browser`/`desktop` 槽位，共享同一个 Workspace 卷实现零拷贝）。

## 本地构建

```bash
docker build -t sandbox-runtime-full:local profiles/full
```
