# 发布 Docker Hub 镜像

[工作流](../.github/workflows/dockerhub.yml)用于发布 DeerFlow 示例的五个运行时镜像。控制面和原有 GHCR 工作流保持独立。

## 首次设置

1. 在 [Docker Hub](https://hub.docker.com/repositories/shellecho) 的 `shellecho` 下确认以下仓库和可见性。首次推送可能自动创建公开仓库，私有镜像请提前建好私有仓库。
2. 使用对这些仓库有读写权限的账号生成 Docker Hub 访问令牌，无需删除权限。在 [GitHub Actions Secrets](https://github.com/shell-echo/sandbox/settings/secrets/actions) 设置 `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN`。不要把令牌写入配置、命令行或日志。
3. 限制发布标签的创建和修改权限，仅允许可信维护者发布。工作流会检查提交属于 main 历史。能推送任意工作流的账号也能更改这项检查。
4. 打开 [Docker Hub sandbox images](https://github.com/shell-echo/sandbox/actions/workflows/dockerhub.yml)，在 main 上选择 Run workflow。手动运行只构建和检查，不登录、不上传。此步骤可在设置凭据前完成。

| Docker Hub 仓库 | [示例配置](../examples/deerflow/sandbox-full.toml)中的镜像字段 |
| --- | --- |
| shellecho/sandbox-full | `capabilities.full.image` |
| shellecho/sandbox-coding-dev | `runtime.docker.image` |
| shellecho/sandbox-egress-gateway | `composable.egress_gateway.image` |
| shellecho/sandbox-vscode | `capabilities.vscode.image` |
| shellecho/sandbox-jupyter | `capabilities.jupyter.image` |

## 正式发布

确认目标提交已通过 CI。在目标提交上创建并推送新的稳定版本标签，例如以下命令会触发真实发布。

```bash
git tag -a v1.0.0 -m "Release v1.0.0"
git push origin refs/tags/v1.0.0
```

原生 Linux AMD64 和 ARM64 运行器分别构建镜像。正式发布会先上传无标签的平台镜像，按摘要拉取并运行[基础检查](../scripts/check-dockerhub-image.sh)。十项全部成功后，依次发布五组双架构索引并核对平台摘要。每组包含 `1.0.0` 和 `sha-<完整提交 SHA>` 两个标签，不更新 `latest`。普通分支推送和预发布标签不会发布。

跨仓库发布没有原子性。若中途失败，先查看 Actions 日志和已发布标签，修复凭据或网络后可重跑失败任务。涉及源码变更时使用新版本。上游依赖可能发生变化，同一提交重新构建也可能产生不同摘要。部署前核对全部镜像，生产环境建议固定索引摘要。

```bash
docker buildx imagetools inspect shellecho/sandbox-full:1.0.0
docker pull shellecho/sandbox-full:1.0.0
```

示例配置使用 `pull_policy = "never"`。请在运行沙箱的 Docker 主机上预拉所需镜像，并把对应字段换成相同的完整引用。私有仓库需要在该主机登录有读取权限的账号。
