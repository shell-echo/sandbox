# Docker 应用部署

[English](docker.md)

本文说明如何使用 Docker 构建和运行 `sandbox` 应用本身。以下命令刻意使用内存 Fake Runtime，且仅开放本地 `/instances` 管理 API，**不会**自动把 Docker 配置为沙箱执行后端。

跨平台边界与支持矩阵参见 [部署概览](deployment.zh-CN.md)。

---

## 已验证范围

仓库 Smoke Test 验证以下 6 项：

1. 根目录 `Dockerfile` 可以构建 Linux 应用镜像；
2. 镜像声明数字用户和用户组 `1000:1000`；
3. 容器启用只读根文件系统、删除全部 Linux capabilities 并禁止权限提升；
4. `8080` 端口仅发布到宿主机回环地址；
5. `/health` 检查成功；
6. 可以创建并列出一个本地 Fake Instance。

> [!NOTE]
> 本 Smoke Test **不验证**受保护 Provider API、Docker 沙箱执行后端、多控制器协同、敌对多租户隔离或生产就绪状态。

---

## 前置条件

- Docker CLI 与可访问的 Linux Docker Engine
- `curl`
- 一个空闲的回环 TCP 端口（默认 `18081`）

---

## 运行 Smoke Test

运行自动 Smoke Test（使用唯一镜像标签和容器名，无论成功或失败均自动清理）：

```bash
./scripts/docker-smoke.sh
```

保留临时镜像以便排查：

```bash
SANDBOX_DOCKER_SMOKE_KEEP_IMAGE=1 \
  ./scripts/docker-smoke.sh
```

更换宿主机回环端口：

```bash
SANDBOX_DOCKER_SMOKE_PORT=28081 \
  ./scripts/docker-smoke.sh
```

---

## 手动开发部署

构建镜像并启动仅绑定宿主机回环地址的加固开发容器：

```bash
docker build --tag sandbox:local .

docker run --rm \
  --name sandbox \
  --publish 127.0.0.1:8080:8080 \
  --env SANDBOX_APPLICATION_MODE=development \
  --env SANDBOX_SERVER_API_HOST=0.0.0.0 \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --pids-limit 128 \
  sandbox:local
```

在另一个终端中验证健康检查：

```bash
curl --fail http://127.0.0.1:8080/health
```

> [!WARNING]
> 本地 `/instances` API 不含终端用户认证，切勿将该端口暴露到不受信任的网络。受保护的 Provider 部署需要单独配置凭据、持久状态、调用方身份与 Gateway 组合。

---

## Docker 沙箱后端属于另一条能力链路

上述应用容器未挂载 Docker Socket。挂载宿主机 Docker Socket 会赋予应用对宿主机 Daemon 的大范围控制权，因此刻意不包含在本应用部署 Smoke Test 中；Docker Provider 能力须使用经过独立审查的配置和集成测试。
