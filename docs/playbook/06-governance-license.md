# Rivulet 治理、许可与 Cleanroom 规则

## 1. 许可证

Rivulet 原创代码与文档采用双许可：

```text
Apache-2.0 OR MIT
```

发布包必须包含 `LICENSE-APACHE`、`LICENSE-MIT`、`NOTICE` 以及适用的来源和
第三方声明。源文件可以使用 SPDX 标识：

```zig
// SPDX-License-Identifier: Apache-2.0 OR MIT
```

## 2. Cleanroom 与来源边界

允许：

1. 阅读 RFC、IETF 资料和官方协议规范。
2. 阅读公开协议文档与测试向量。
3. 对公开标准或独立实现做黑盒行为对比。
4. 在开发与测试中使用外部工具做互操作，但不把它们加入运行时依赖。
5. 在保留许可与归属的前提下参考兼容许可的公开接口和测试向量。
6. 按 ADR 0013 批准的外部依赖，保留许可证、NOTICE、来源 URL、固定哈希和
   平台验证记录。

禁止：

1. 复制不兼容许可证的源码。
2. 去除第三方版权、许可或来源声明。
3. 复制其他产品的 API 名称、配置结构或内部模型作为 Rivulet API。
4. 在没有来源记录的情况下 vendor 代码。
5. 把外部测试工具、参考实现或基准资产打进 Rivulet 发行物。

## 3. 依赖政策

新增依赖必须同时满足：

1. 优先复用 Rivulet 现有代码、Zig 标准库和 Zig 生态；不为了纯 Zig
   重复实现成熟、复杂且跨平台的 C 能力。
2. 固定到经批准的 URL 和完整包/内容哈希；
3. 共享包依赖必须在 Linux、macOS、Windows 上可构建；FreeBSD 作为可选
   手工验证目标；
4. 静态链接优先，动态链接必须记录 `linkage_exception`；
5. 通过格式、测试、构建、跨平台交叉构建和安全审查；
6. 有 Rivulet 自己的替换接口，不把产品 API 绑定到第三方对象模型；
7. 许可证必须由 `deny` 检查器验证：SPDX 表达式符合允许/审查/拒绝列表，
   许可证文本存放于 `licenses/third-party/`，SHA-256 与
   `policy/deny.toml` 一致；
8. 记录在 `THIRD_PARTY_NOTICES.md` 和 `policy/deny.toml`，并在使用它的
   包 `NOTICE`、`PROVENANCE.md` 中记录；
9. 在发布包中禁止 `.path`、Git 和 submodule 依赖。

`std.crypto` 是首选基础密码学提供者；若 Zig 标准库和 Zig 生态不满足需求，
经安全审查的跨平台 C 库可以作为补充。密码学/TLS 依赖必须标记为
`category = "crypto_tls"` 并提供 `security_review_ref`；必须重跑协议向量、
负面认证、篡改和重放测试。TLS server 传输栈的选择仍为显式 deferred 决策，
详见 ADR 0008 和 ADR 0013。

## 4. 包命名与边界

- 公开包位于 `packages/rivulet-<name>/`。
- Zig 包符号为 `.rivulet_<name>`，模块名为 `rivulet_<name>`。
- 公共包名不使用内部层级词，例如 `wire`、`codec` 或 `core`。
- 协议包可依赖 Zig 标准库、其他经批准的 Rivulet 协议包，以及满足 ADR 0013
  和 `policy/deny.toml` 的外部依赖。
- 产品运行时、Control API、配置、Registry、事件、指标和媒体流水线不强行
  进入共享协议包。

完整规则见 ADR 0006 和 `policy/deny.toml`。

## 5. 版本与发布

- 所有共享包保持在 `0.x.y`，不预设或自动发布 `1.0.0`。
- 开发版本可以使用 `0.0.0-dev`。
- 可发布版本从 `0.1.0-rc.1` 或 `0.1.0` 开始。
- 每个 tag 只对应一个包和一个版本。
- 已发布版本、tag 和归档资产不可复用、覆盖或移动。
- 正式归档只能由受保护的 GitHub Actions 在干净 checkout 中构建和发布。
- `workflow_dispatch` 只允许 dry-run；正式发布必须由明确的人工指令和受保护
  Environment 审批触发。
- 发布物必须包含归档、`SHA256SUMS`、包哈希和 `release-manifest.json`，并
  使用 URL 加哈希完成干净消费者冒烟测试。

## 6. 公开仓库规则

- 公开文档只描述 Rivulet 和通用外部消费者。
- 不在公开仓库中包含内部交接记录、私有集成背景、本机绝对路径或凭据。
- GitHub Actions 固定到经核对的完整 commit SHA。
- 默认权限为只读；只有受保护的发布作业拥有最小必要写权限。
- `main` 分支、发布 tag 和发布 Environment 必须受 Ruleset 与人工审批保护。
- 仓库设置和供应链策略见 `docs/governance/github-repository-rules.md`。

## 7. 发布前检查

1. 许可证、NOTICE、来源和第三方声明完整。
2. 所有本地与远程 CI 检查通过。
3. 版本、tag、manifest 和 CHANGELOG 一致。
4. 包内容允许列表、依赖审批和链接审计通过。
5. 干净消费者可以使用归档 URL 与固定哈希构建和测试。
6. 未获明确人工发布指令时，不创建 tag、draft release 或公开 Release。
