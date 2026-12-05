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
