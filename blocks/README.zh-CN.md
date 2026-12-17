# 内部能力块清单（`blocks/`）

[English](README.md)

`blocks/` 定义了受审阅的内部 `Block` 清单格式（`sandbox.runtime/v1alpha1`）与加载校验器，用于向本地可组合能力注册表（`internal/composable/`）声明可运行的运行时能力块。

- **定位边界**：仅用于内部运行时能力块描述，**不属于** Provider 或 Product 契约通信包。
- **启动校验**：在启动期编译为不可变 `CapabilitySpec` 前，强制校验清单体积、参数数量、镜像引用格式与安全标识符规则。

声明式能力的配置与编译方式请参阅 [`docs/composable-capabilities.zh-CN.md`](../docs/composable-capabilities.zh-CN.md)。
