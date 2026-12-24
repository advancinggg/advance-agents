<p align="center">
  <img src="docs/assets/banner.png" alt="Advance Agents" width="640">
</p>

<p align="center">
  <strong>Runtime gobernado por capacidades para agentes de IA autónomos nativos del sistema de archivos.</strong>
</p>

<p align="center">
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg?style=for-the-badge" alt="MIT OR Apache-2.0"></a>
  <a href="https://github.com/advancinggg/advance-agents/releases"><img src="https://img.shields.io/github/v/release/advancinggg/advance-agents?include_prereleases&style=for-the-badge" alt="Latest release"></a>
  <a href="https://github.com/advancinggg/advance-agents/stargazers"><img src="https://img.shields.io/github/stars/advancinggg/advance-agents?style=for-the-badge" alt="GitHub stars"></a>
  <a href="https://x.com/Advancinggg"><img src="https://img.shields.io/badge/follow-%40Advancinggg-000000?style=for-the-badge&logo=x&logoColor=white" alt="Follow @Advancinggg on X"></a>
  <img src="https://img.shields.io/badge/MSRV-Rust%201.91.0-orange?style=for-the-badge" alt="MSRV Rust 1.91.0">
</p>

<p align="center">
  <a href="README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <b>Español</b>
</p>

---

## Resumen

**advance-agents** es un framework de runtime en Rust gobernado por capacidades para construir
sistemas multiagente nativos del sistema de archivos y basados en paso de mensajes.

- **Principal Único (`Agent`)**: Cada Agente es un territorio de directorio dentro de un único
  workspace versionado con Git, propietario de sus archivos, memoria persistente
  (`.agent/memory/`, `.agent/tasks/`), declaraciones de capacidades L0, grants dinámicos L1 y
  jerarquía de agentes hijos/subagentes. Los agentes se coordinan mediante **paso de mensajes**
  y el primitivo `await-replies`, nunca por memoria compartida.
- **Cuatro Dimensiones Ortogonales de Ejecución (`Trigger × Target × Lifecycle × Environment`)**:
  En lugar de taxonomías rígidas de componentes, cada Agente posee ejecuciones declarativas o
  gestionadas por API (`.agent/executions.yaml` + `.runtime/executions.db`) que combinan
  cualquier `Trigger` (`Manual`, `Cron`, `Interval`, `OnceAt`, `Event`, `FileWatch`, `Webhook`,
  `Composite`), `Target` (turno `Behavior` vs. punto de entrada `Program`), `Lifecycle`
  (`OneShot` **Automations** vs. `Persistent` **Services**) y `Environment` (`Native`, `Wasm`,
  `OsSandbox`) bajo autoridad estricta de subconjunto del Agente propietario.
- **Isomorfismo de Doble Capa + Sandbox de Kernel**: Los comportamientos first-party corren a
  velocidad `Native` dentro de un crate aislado sin I/O ambiental
  (`crates/agent-behavior-native`, sin materializar `.agent/behavior.wasm` en el disco del
  usuario) atravesando **exactamente el mismo** pipeline L0/L1 `HostCapabilities` y frontera de
  turno protegido C216 que los `Wasm` Components aislados (herramientas dinámicas/Packs,
  comportamientos personalizados sobre una ABI WIT estrecha de 5 funciones y programas WASM
  deterministas con CPU fuel + preempción de epoch compartida de 100 ms por defecto) y los
  procesos `OsSandbox` (confinamiento macOS Seatbelt `(deny default)`).

Este repositorio se publica para **inspirar a la comunidad open source** y ofrecer a quienes
construyen una base de núcleo de capacidades que puedan estudiar, embeber y extender. Eres
bienvenido a construir tus propios clientes de agentes, herramientas y runtimes sobre él.

## Embeber el núcleo

Depende del crate fachada [`crates/advance-core`](crates/advance-core):

```toml
advance-core = { git = "https://github.com/advancinggg/advance-agents", tag = "v0.1.102" }
```

## Arquitectura de un vistazo

El workspace tiene 39 crates. Todo está invertido en dependencias a través de `shared-types`.

### Núcleo del runtime

| Crate | Rol |
|---|---|
| `crates/shared-types` | Hogar de la inversión de dependencias: DTOs, `HostCapabilities`, `ExecutionSpec` de 4 ejes y traits puerto (`Arc<dyn Trait>`). |
| `crates/agent-behavior-native` | Bucle nativo first-party `#![forbid(unsafe_code)]` sin I/O ambiental (`NativeMessageHandler`). |
| `crates/runtime` | Host Wasmtime Component Model: carga, inyección L0, preempción Fuel + Epoch, circuit breakers. |
| `crates/runtime-compose` | Raíz de composición (`src/wiring.rs`), `TurnExecutionContext<E>` C216 agnóstico de motor, callables JSON directos, `ProgramExecutor`. |
| `crates/advance-home` | Scaffolding de workspaces sin `.wasm` en disco y gestión del ciclo de vida del home. |
| `crates/cli` | Punto de entrada binario (`advance`). |
| `crates/advance-core` | Fachada pública del surface OSS soportado. |

### Capacidades (superficies host-function y direct-callable)

`cap-fs` · `cap-secrets` · `cap-http` · `cap-llm` · `cap-grant` · `cap-memory` ·
`cap-tools` · `cap-skills` · `cap-mcp` · `cap-channel` · `cap-lifecycle` · `cap-sandbox` ·
`cap-data` · `cap-ui` · `cap-contractors`

### Servicios

`git` · `database` · `event-bus` · `messaging` / `reply-tracker` · `run-manager` ·
`scheduler` / `auto-loop` · `context-engine` · `client-api` · `genui` ·
`cost-tracker` · `pack-manager` · `embedded-runtime-bridge` · `system-acceptance`

### Clientes de referencia

| Ruta | Rol |
|---|---|
| `clients/web-console/` | Consola web de referencia embebida (Agents, Conversación y Temas Semánticos, Automations, Services) sobre la client API. |
| `crates/client-api/sdk-artifacts/` | Contrato SDK cliente CONTRACT-192 generado. |

## Compilar y probar

**Prerrequisitos**

- **Rust 1.91.0** — fijado en [`rust-toolchain.toml`](rust-toolchain.toml)
- Opcional: target `wasm32-unknown-unknown` para reconstruir fixtures WASM guest

```bash
cargo build --workspace
cargo test --workspace
```

CI ejecuta `fmt --check`, `clippy` , `build`, `test` y `cargo deny` en cada cambio.

## Extender

1. Define contratos de comportamiento como traits en `crates/shared-types`.
2. Construye las implementaciones concretas en la raíz de composición
   (`crates/runtime-compose/src/wiring.rs`) y pásalas como `Arc<dyn Trait>`.
3. Para cambiar comportamiento — nuevo proveedor LLM, adaptador de canal o backend de
   almacenamiento — implementa el puerto y cablealo en la raíz. No hagas fork de crates.

Los clientes de agentes construidos por la comunidad deberían tratar `advance-core` y la
client API / shared SDK como la superficie estable de embedding, y mantener UI, cuentas y
hosting específicos del producto fuera de este repositorio.

## Estado del proyecto

| Área | Estado |
|---|---|
| Núcleo runtime | En el árbol (pre-1.0) |
| Device mesh / inferencia local-mesh | En progreso |
| Fachada pública (`advance-core`) | Entregada |
| Contribuciones de código externas | Aún no aceptadas; issues y discusión bienvenidos |

## Contacto

- **Sitio web**: [advance.studio](https://advance.studio)
- **X / Twitter**: [@Advancinggg](https://x.com/Advancinggg)
- **Email**: [admin@advance.studio](mailto:admin@advance.studio)

Reportes de bugs y solicitudes de funciones vía
[GitHub Issues](https://github.com/advancinggg/advance-agents/issues).

## Licencia

Bajo una de:

- Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT ([LICENSE-MIT](LICENSE-MIT))

a tu elección.

> Este proyecto **no acepta actualmente contribuciones de código externas**; issues y
> discusión son bienvenidos. El copyright se mantiene consolidado para preservar una opción
> futura de relicenciamiento.
