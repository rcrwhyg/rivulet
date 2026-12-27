# Rivulet 工程总览

本手册记录 Rivulet 的工程边界、设计原则和研发路线。

- 产品：**Rivulet Media Server**
- 短名：**Rivulet**
- CLI：`rivulet`
- 仓库：`rcrwhyg/rivulet`
- 许可：**Apache-2.0 OR MIT**
- 生命周期：当前为 Phase 7 前置整理；共享包仍为 `0.0.0-dev`，尚未正式发布

## 1. 定位

Rivulet 是一个独立设计的纯 Zig 流媒体服务内核和库家族，目标是以可审计、
可测试、可独立发布的协议库构建多协议媒体服务。

## 2. 不可妥协原则

1. 运行时逻辑使用 Zig 实现；不引入未经批准的第三方 C/C++ 运行时依赖。
2. 基础密码学原语只使用经批准的 `std.crypto`；具体规则见 ADR 0008。
3. 协议解析、编解码和状态机保持 sans-I/O，socket、定时器和事件循环由传输
   适配器拥有。
4. 内存、队列、缓冲区、状态表和重放窗口都必须有显式上限与所有权约定。
5. 协议兼容以正式 RFC、官方规范、固定字节向量、畸形输入和独立互操作测试
   为依据。
6. 共享包保持独立 manifest、独立测试和 `0.x.y` 版本线；对外依赖只能使用
   经批准的 URL 加固定哈希。
7. 公开文档只描述 Rivulet 和通用外部消费者，不携带内部协作记录、私有接入
   背景或无关项目材料。

## 3. 分层

```text
apps/rivulet
  服务启动、配置、信号、CLI 和适配器编排

libs/core, libs/net, libs/media
  基础类型、网络/定时器、帧/Track/Stream/Pipeline 与背压

libs/protocols, libs/crypto-transport
  协议适配、媒体桥接、SRT/WebRTC 传输组合与会话编排

libs/formats, libs/config, libs/observability, libs/server
  容器与分发原语、配置校验、事件/指标、Control API 与服务端适配

packages/rivulet-*
  可独立消费的纯协议包；依赖规则见 ADR 0006 和 policy/deny.toml
```

## 4. 阶段路线

完整阶段说明见根目录 [`ROADMAP.md`](../../ROADMAP.md) 和
[`docs/governance/project-lifecycle.md`](../governance/project-lifecycle.md)：

1. Phase 0：仓库、许可、ADR、策略、CI 与发布闸门。
2. Phase 1：网络与媒体内核。
3. Phase 2：配置、Control API、事件与指标。
4. Phase 3：RTMP/RTSP 协议核。
5. Phase 4：容器格式、录制恢复与分发原语。
6. Phase 5：SRT、WebRTC、DTLS/SRTP、ICE/TURN 与 DataChannel。
7. Phase 6：SIP、GB28181 与 ONVIF 有界子集。
8. Phase 7：稳定性、性能、集群接口与发布工程。

## 5. 本手册目录

- [`04-protocol-api-principles.md`](04-protocol-api-principles.md)：协议与
  API 设计原则
- [`05-roadmap-engineering.md`](05-roadmap-engineering.md)：阶段研发路线与
  工程纪律
- [`06-governance-license.md`](06-governance-license.md)：许可、Cleanroom
  与依赖治理

## 6. 当前门槛

- Phase 5 的自动化与本机互操作证据已记录在
  [`docs/governance/phase-5-closeout.md`](../governance/phase-5-closeout.md)。
- Phase 6 的 SIP、GB28181 信令/媒体与 ONVIF 有界子集已记录在对应治理文档；
  真实 GB28181 设备和外部 ONVIF 设备/VMS 验收仍为独立 blocked 项。
- Phase 7 的稳定性、性能、集群和发布工程尚未完成。
- 共享包正式发布必须满足 ADR 0007、ADR 0009 和受保护发布流程；未获明确指令
  不创建 tag 或 Release。
