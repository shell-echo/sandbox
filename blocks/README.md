# Internal Block Manifests (`blocks/`)

[简体中文](README.zh-CN.md)

`blocks/` defines the reviewed internal `Block` manifest format (`sandbox.runtime/v1alpha1`) and registry loader used to declare runnable runtime blocks for the Local Composable Capability Registry (`internal/composable/`).

- **Scope**: Internal runtime-block specification only — **not** a Provider or Product wire contract package.
- **Validation**: Enforces strict YAML/field bounds (size, argument counts, image digest/reference syntax, and safe identifier patterns) before manifests can be compiled into immutable `CapabilitySpec` entries at startup.

See [`docs/composable-capabilities.md`](../docs/composable-capabilities.md) for how declarative capabilities are configured and compiled.
