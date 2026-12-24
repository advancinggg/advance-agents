<p align="center">
  <img src="docs/assets/banner.png" alt="Advance Agents" width="640">
</p>

<p align="center">
  <strong>能力治理的文件系统原生自主 AI 智能体运行时。</strong>
</p>

<p align="center">
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg?style=for-the-badge" alt="MIT OR Apache-2.0"></a>
  <a href="https://github.com/advancinggg/advance-agents/releases"><img src="https://img.shields.io/github/v/release/advancinggg/advance-agents?include_prereleases&style=for-the-badge" alt="Latest release"></a>
  <a href="https://github.com/advancinggg/advance-agents/stargazers"><img src="https://img.shields.io/github/stars/advancinggg/advance-agents?style=for-the-badge" alt="GitHub stars"></a>
  <a href="https://x.com/Advancinggg"><img src="https://img.shields.io/badge/follow-%40Advancinggg-000000?style=for-the-badge&logo=x&logoColor=white" alt="Follow @Advancinggg on X"></a>
  <img src="https://img.shields.io/badge/MSRV-Rust%201.91.0-orange?style=for-the-badge" alt="MSRV Rust 1.91.0">
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b> · <a href="README.es.md">Español</a>
</p>

---

## 概览

**advance-agents** 是一个用 Rust 编写、受能力内核治理的运行时框架，用于构建文件系统原生、
基于消息传递的多智能体系统。

- **唯一主体（`Agent`）**：每个智能体都是单一 Git 版本化工作区中的目录级领地（目录即智能体），
  拥有自己的文件、持久化记忆（`.agent/memory/`、`.agent/tasks/`）、L0 能力声明、L1 动态授权与
  父子/子代理树形谱系。智能体之间通过**消息传递**与 `await-replies` 原语协作，而非共享内存。
- **四个纯正交执行维度（`Trigger × Target × Lifecycle × Environment`）**：摒弃僵化的多组件类型分类，
  每个智能体在其权限子集内拥有声明式或 API 管理的执行单元（`.agent/executions.yaml` +
  `.runtime/executions.db`），自由组合 `Trigger`（`Manual`、`Cron`、`Interval`、`OnceAt`、`Event`、
  `FileWatch`、`Webhook`、`Composite`）、`Target`（`Behavior` 智能体轮次 vs. `Program` 确定性程序）、
  `Lifecycle`（`OneShot` **自动化 Automations** vs. `Persistent` **常驻服务 Services**）与
  `Environment`（`Native`、`Wasm`、`OsSandbox`）。
- **双层同构（Dual-Layer Isomorphism）+ 内核沙箱**：官方一等智能体行为运行在零环境 I/O 的独立受限
  crate（`crates/agent-behavior-native`，用户磁盘上零 `.agent/behavior.wasm` 落盘）中，以 `Native`
  原生速度穿过与 `Wasm` 沙箱组件（动态/Pack 工具、基于收窄 5 函数 WIT ABI 的自定义行为、默认开启
  CPU Fuel + 共享 100 ms Epoch 抢占的确定性 WASM 程序）及 `OsSandbox` 进程（macOS Seatbelt
  `(deny default)` 内核隔离）**完全一致**的 L0/L1 `HostCapabilities` 授权管线与 C216 受保护轮次边界。

本仓库开源的目的是**启发开源社区**，并为构建者提供可学习、可嵌入、可扩展的能力内核基础。
欢迎在此之上构建你自己的 agent 客户端、工具与运行时。

## 嵌入内核

依赖单一门面 crate [`crates/advance-core`](crates/advance-core)：

```toml
advance-core = { git = "https://github.com/advancinggg/advance-agents", tag = "v0.1.101" }
```

## 架构一览

工作区共 39 个 crate，全部通过 `shared-types` 做依赖倒置。

### 运行时核心

| Crate | 职责 |
|---|---|
| `crates/shared-types` | 依赖倒置中枢：DTO、`HostCapabilities`、四轴 `ExecutionSpec`、端口特质（`Arc<dyn Trait>`）。 |
| `crates/agent-behavior-native` | `#![forbid(unsafe_code)]`、零环境 I/O 的官方原生智能体行为循环（`NativeMessageHandler`）。 |
| `crates/runtime` | Wasmtime Component Model 宿主：加载、L0 能力注入、Fuel + Epoch 抢占、熔断器。 |
| `crates/runtime-compose` | 生产组合根（`src/wiring.rs`）、引擎无关 C216 `TurnExecutionContext<E>`、直连 JSON Callables、`ProgramExecutor`。 |
| `crates/advance-home` | 无 `.wasm` 驱动落盘的智能体工作区脚手架与生命周期管理。 |
| `crates/cli` | 二进制入口（`advance`）。 |
| `crates/advance-core` | 公开门面，再导出受支持的 OSS 表面。 |

### 能力（宿主函数与直连 Callable 面）

`cap-fs` · `cap-secrets` · `cap-http` · `cap-llm` · `cap-grant` · `cap-memory` ·
`cap-tools` · `cap-skills` · `cap-mcp` · `cap-channel` · `cap-lifecycle` · `cap-sandbox` ·
`cap-data` · `cap-ui` · `cap-contractors`

### 服务

`git` · `database` · `event-bus` · `messaging` / `reply-tracker` · `run-manager` ·
`scheduler` / `auto-loop` · `context-engine` · `client-api` · `genui` ·
`cost-tracker` · `pack-manager` · `embedded-runtime-bridge` · `system-acceptance`

### 参考客户端

| 路径 | 职责 |
|---|---|
| `clients/web-console/` | 嵌入的参考 Web 控制台（Agents、会话流与语义话题、Automations、Services，基于 client API）。 |
| `crates/client-api/sdk-artifacts/` | 生成的 CONTRACT-192 客户端 SDK 契约。 |

## 构建与测试

**前置条件**

- **Rust 1.91.0** —— 见 [`rust-toolchain.toml`](rust-toolchain.toml)
- 可选：重建 guest WASM fixture 时需要 `wasm32-unknown-unknown`

```bash
cargo build --workspace
cargo test --workspace
```

CI 在每次变更上运行 `fmt --check`、`clippy`、`build`、`test` 与 `cargo deny`。

## 扩展方式

1. 在 `crates/shared-types` 中以特质定义行为契约。
2. 在组合根（`crates/runtime-compose/src/wiring.rs`）构造具体实现，并以 `Arc<dyn Trait>` 注入。
3. 要更换行为（新 LLM 提供商、通道适配器或存储后端），实现对应端口并在组合根接线 —— 不要 fork crate。

社区构建的 agent 客户端，建议以 `advance-core` 以及 client API / shared SDK 作为稳定嵌入面，
将产品特定的 UI、账户与托管放在本仓库之外。

## 项目状态

| 区域 | 状态 |
|---|---|
| 运行时核心 | 已入库（pre-1.0） |
| 设备网格 / 本地网格推理 | 进行中 |
| 公开门面（`advance-core`） | 已交付 |
| 外部代码贡献 | 暂不接受；欢迎 Issue 与讨论 |

## 联系

- **网站**：[advance.studio](https://advance.studio)
- **X / Twitter**：[@Advancinggg](https://x.com/Advancinggg)
- **Email**：[admin@advance.studio](mailto:admin@advance.studio)

缺陷报告与功能请求请通过
[GitHub Issues](https://github.com/advancinggg/advance-agents/issues) 提交。

## 许可证

任选其一：

- Apache License 2.0（[LICENSE-APACHE](LICENSE-APACHE)）
- MIT（[LICENSE-MIT](LICENSE-MIT)）

> 本项目**目前不接受外部代码贡献**；欢迎 Issue 与讨论。版权保持集中，以便未来保留重新许可的选项。
