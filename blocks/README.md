# Internal Block Manifests (`blocks/`)

[简体中文](README.zh-CN.md)

Defines the internal `Block` manifest format (`sandbox.runtime/v1alpha1`) and registry loader used to declare runnable runtime blocks for the Local Composable Capability Registry (`internal/composable/`).

- **Scope**: Internal runtime-block specification only—**not** a Provider or Product wire contract package.
- **Startup validation**: Enforces strict YAML and field bounds (manifest size, argument counts, image digest/reference syntax, and safe identifier patterns) before compiling manifests into immutable `CapabilitySpec` entries.

See [`docs/composable-capabilities.md`](../docs/composable-capabilities.md) for declarative capability configuration and compilation details.
