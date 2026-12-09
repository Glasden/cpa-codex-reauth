# cpa-codex-reauth

CLIProxyAPI (CPA) 插件：基于 [boji1334/reauth-web](https://github.com/boji1334/reauth-web) 协议登录核心，用于自动巡检并重新登录 CPA 中提示「需重登」的 Codex 账号，或通过 CPA 侧边栏插件面板手动一键重登。

## 架构

- **`plugin/`**（Go `c-shared` `.so` 插件）：
  - 直接通过 CPA Host ABI (`host.auth.list` / `host.auth.get` / `host.auth.save` / `host.routing.reset_cooldown`) 读取 Codex 账号状态、写回新 token 并热加载、清除残留冷却。
  - 通过 `usage.handle` 实时监听 401 / `refresh_token_invalidated` 等失败事件并结合后台定时轮询。
  - 内置管理面板 `/v0/resource/plugins/cpa-codex-reauth/ui`（在 CPAMP / CPAMC 侧边栏自动显示为 **Codex Reauth**，自动复用面板管理密钥与深浅色主题）。
  - 凭据以 `0600` 权限仅保存在本地 `state_file`（默认 `/opt/cpa/plugins/cpa-codex-reauth-state.json`），前端永不回显密码与 2FA 密钥。
- **`worker/`**（伴随 Docker 容器 `cpa-reauth-worker`）：
  - 仅监听 `127.0.0.1:18319`，使用与插件共享的随机令牌文件鉴权（`X-Worker-Token`）。
  - 原样复用 `reauth-web` 的 `vendor/lib/` + `curl-cffi==0.15.0`，并在 OAuth 工作区选择阶段按 CPA 现有 `account_id` 精准锁定 Team workspace，避免重登掉回个人免费工作区。

## 构建与部署

```bash
./build.sh
./deploy.sh
```

构建产物：
- Docker 镜像：`cpa-reauth-worker:0.1.2`（仅监听 `127.0.0.1:18319`）
- CPA 动态库插件：`dist/cpa-codex-reauth-v0.1.2.so`（基于 `golang:1.22-bookworm` 构建，与 CPA Debian 12 容器 glibc 2.36 一致）

> 默认构建与部署脚本面向 `linux/arm64`；`amd64` 环境按需调整 `build.sh` 中的编译环境变量与 `deploy.sh` 中的插件目录即可。代理地址可通过 `REAUTH_PROXY` 环境变量或插件面板配置。

## 致谢

- 感谢 **[LINUX DO](https://linux.do)** 社区——秉持「真诚、友善、团结、专业，共建你我引以为荣之社区」的理念，让技术分享与交流互助成为日常，也是本项目诞生与开源的初衷。
- 感谢 **[boji1334/reauth-web](https://github.com/boji1334/reauth-web)** 提供协议重登核心实现（`worker/vendor/lib/` 复用自该项目，遵循原 MIT 协议）。
- 感谢 **[CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI)** 提供灵活的插件机制与 Host ABI 支持。

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源；`worker/vendor/lib/` 目录保留上游 [reauth-web MIT License](./worker/vendor/LICENSE)。
