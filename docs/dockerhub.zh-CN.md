# 发布 Docker Hub 镜像

[Docker Hub 发布工作流](../.github/workflows/dockerhub.yml) 用于构建并发布 DeerFlow 示例所需的五个运行时镜像。控制面应用镜像与原有 GHCR 发布工作流保持独立。

---

## 首次设置

1. **确认仓库可见性**：在 [Docker Hub](https://hub.docker.com/repositories/shellecho) 的 `shellecho` 命名空间下确认下表五个仓库。首次推送可能会自动创建公开仓库，私有镜像请提前手动建好私有仓库。
2. **配置发布令牌**：使用对目标仓库拥有读写权限的账号生成 Docker Hub 访问令牌（无需删除权限），并在 [GitHub Actions Secrets](https://github.com/shell-echo/sandbox/settings/secrets/actions) 中设置 `DOCKERHUB_USERNAME` 与 `DOCKERHUB_TOKEN`。切勿将令牌写入配置、命令行或日志。
3. **收敛标签与分支权限**：限制发布标签的创建与修改权限，仅允许可信维护者触发发布。工作流会校验提交属于 `main` 历史；注意能推送任意工作流的账号同样有权限修改该检查。
4. **先做无上传试跑**：打开 [Docker Hub sandbox images](https://github.com/shell-echo/sandbox/actions/workflows/dockerhub.yml)，在 `main` 上点击 **Run workflow**。手动触发仅执行构建与检查，不登录、不上传，可在配置 Secrets 前先行验证。

| Docker Hub 仓库 | [示例配置](../examples/deerflow/sandbox-full.toml) 中的镜像字段 |
| :--- | :--- |
| `shellecho/sandbox-full` | `capabilities.full.image` |
| `shellecho/sandbox-coding-dev` | `runtime.docker.image` |
| `shellecho/sandbox-egress-gateway` | `composable.egress_gateway.image` |
| `shellecho/sandbox-vscode` | `capabilities.vscode.image` |
| `shellecho/sandbox-jupyter` | `capabilities.jupyter.image` |

---

## 正式发布

确认目标提交已通过 CI 后，在该提交上创建并推送稳定版本标签以触发发布：

```bash
git tag -a v1.0.0 -m "Release v1.0.0"
git push origin refs/tags/v1.0.0
```

### 发布流程与标签规则

- **原生双架构构建与预检**：原生 Linux AMD64 与 ARM64 运行器分别构建镜像，先上传无标签平台镜像，再按摘要拉取并执行 [基础检查脚本](../scripts/check-dockerhub-image.sh)。
- **全绿后发布索引**：全部十项检查通过后，工作流依次发布五组双架构索引并核对平台摘要。
- **版本标签约束**：每组镜像仅推送 `1.0.0` 与 `sha-<完整提交 SHA>` 两个标签，不更新 `latest`；普通分支推送与预发布标签不会触发发布。

### 故障恢复与生产预拉建议

- **非原子失败处理**：跨仓库发布不具备原子性。若中途失败，请先核查 Actions 日志与已发布标签，修复凭据或网络问题后重跑失败任务；涉及源码变更时请升级新版本号。
- **上游依赖变化与摘要锁定**：上游基础镜像或依赖可能随时间变化，同一提交重跑也可能产出不同摘要。部署前请核对全部镜像，生产环境建议固定索引摘要。

检查多架构索引并预拉镜像：

```bash
docker buildx imagetools inspect shellecho/sandbox-full:1.0.0
docker pull shellecho/sandbox-full:1.0.0
```

> [!TIP]
> 示例配置默认使用 `pull_policy = "never"`。请在运行沙箱的 Docker 宿主机上提前拉取所需镜像，并将配置字段替换为完全一致的镜像引用；若使用私有仓库，需先在该宿主机登录具备拉取权限的账号。
