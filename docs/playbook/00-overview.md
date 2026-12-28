# Rivulet 工程总览

本手册记录 Rivulet 的工程边界、设计原则和当前能力范围。

- 产品：**Rivulet Media Server**
- 短名：**Rivulet**
- CLI：`rivulet`
- 仓库：`rcrwhyg/rivulet`
- 许可：**Apache-2.0 OR MIT**
- 状态：development preview；共享包仍为 `0.0.0-dev`，尚未正式发布

## 1. 定位

Rivulet 是一个独立设计的纯 Zig 流媒体服务内核和库家族，目标是以可审计、
可测试、可独立发布的协议库构建多协议媒体服务。

## 2. 不可妥协原则

1. Zig 优先；经批准的跨平台外部依赖（包括 C 库）可以接入，许可证、
   平台、静态链接与安全审查规则见 ADR 0013 和 `policy/deny.toml`。
2. 密码学与 TLS 依赖按“Zig 标准库 → Zig 生态 → 经批准的 C 库”顺序评估；
   具体规则见 ADR 0008 和 ADR 0013。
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
  可独立消费的协议包；依赖规则见 ADR 0006、ADR 0012、ADR 0013 和
  policy/deny.toml
```

## 4. 当前能力范围

- 可移植网络循环、定时器、socket、数据包、缓冲区和背压原语；
- 帧、轨道、流、生产者/消费者、环形缓冲区、GOP 缓存与媒体管线；
- JSON 配置校验、schema 与示例文档；
- Control API v0、事件历史、SSE 分发与 Prometheus 文本指标；
- RTMP、RTSP、RTP/RTCP、SDP、STUN、ICE-lite、TURN、DTLS、SRTP、SRT、
  SIP、GB28181 与 ONVIF 的 sans-I/O 协议核心和适配器；
- MP4/fMP4、MPEG-TS/PS、FLV、HLS/LL-HLS 与录制恢复原语；
- 可选 CLI 传输适配器：SRT、WebRTC HTTP 信令、TURN UDP/TCP、SIP UDP/TCP、
  GB28181 信令与 ONVIF HTTP/SOAP 有界子集。

## 5. 本手册目录

- [`04-protocol-api-principles.md`](04-protocol-api-principles.md)：协议与
  API 设计原则
- [`06-governance-license.md`](06-governance-license.md)：许可、Cleanroom
  与依赖治理

## 6. 当前边界

- 实时 RTMP/RTSP/HLS 监听器尚未由 CLI 提供；对应协议核心保持 sans-I/O。
- ONVIF `GetStreamUri` 返回配置的 URI，尚未启动实时 RTSP 媒体会话。
- GB28181 真实设备验收与外部 ONVIF 设备/VMS 互操作尚未验证。
- TLS server 传输栈的选择见 ADR 0008；当前网络适配器为明文。
- 共享包发布遵循 ADR 0007、ADR 0009 与受保护发布流程；未获明确指令不创建
  tag 或 Release。
