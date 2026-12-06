# NAS 迭代起点

核对日期：2026-12-06（Asia/Shanghai）。本分支保存 NAS 已部署版本的源码起点。

## 版本与来源

- 上游：<https://github.com/riba2534/happyclaw>
- 个人 fork：<https://github.com/trash-boy/happyclaw>
- `package.json` 版本：`1.0.0`。识别部署版本请同时使用提交号。
- NAS `DEPLOYED_REVISION` 基线：`c30fa04ac29ceaf940ab331b6e4fde5164c8ae8f`。
- 上游提交时间：2026-11-08 03:37:32（北京时间）。
- NAS 前端 build ID：`812fc33546cb16d7`。
- 检查时容器运行中，`GET /api/health` 返回 `healthy`，database、queue 均为 `true`。

## 已保留的部署差异

逐一对比上述上游提交的全部 Git 跟踪文件，NAS 没有缺失文件，只有以下两处内容变化：

1. `src/web.ts`：服务器监听 `process.env.WEB_HOST || "127.0.0.1"`。
2. `web/index.html`：iOS standalone PWA 启动时，在没有 hash 的情况下以当前路径及查询参数初始化 hash。

已检查的源码目录没有额外的未跟踪源码文件。本分支不包含运行数据、凭据、依赖目录或 NAS 构建产物。

SDK `0.3.296`、Claude Code CLI `2.1.296`、agent-browser `0.39.0` 已由上游基线的 manifests/lockfiles 固定，未额外修改。NAS runner 的依赖目录链接到根目录，这是部署方式的一部分。

## 本机迭代

`origin` 指向个人 fork，`upstream` 指向原项目。本地 `codex/iterate` 分支从本分支开始。
fork 的 `main` 保留创建 fork 时的上游版本 `2eabc316`，比 NAS 基线多 314 个提交。

```bash
git switch codex/iterate
npm ci
npm --prefix container/agent-runner ci
npm --prefix web ci
make typecheck
make build
```

本地开发使用自己的配置。NAS 采用 `single_user_host` 模式，后端 `WEB_HOST=127.0.0.1`、`WEB_PORT=3001`；前端构建时设置 `VITE_BASE_PATH=/happyclaw/`，反向代理去除该前缀。复现前端路径时可使用：

```bash
VITE_BASE_PATH=/happyclaw/ npm run build:all
```

本次只建立源码 fork 和迭代分支，没有安装本地依赖、构建或部署新功能，也没有修改 NAS。上游 `DEPLOYMENT.md` 描述的是维护者的 Mac mini，不能直接作为本 NAS 的部署流程。
