# Rivulet 分阶段研发路线与工程纪律

## 1. 总原则

1. 先库，后 server；先协议内核，后控制面。
2. 先 passthrough，后录制、集群、高级特性。
3. 先 Linux，后 macOS，再 Windows。
4. 先标准协议，后 Rivulet 私有扩展。
5. 每个模块必须可独立测试。
6. 不允许为了短期速度引入 C/C++ 依赖。

## 2. Phase 0：前置铺路

### 目标

正式确立项目身份、许可证、依赖策略和测试基线。

### 任务

1. 项目定名为 Rivulet。
2. 将项目、包名、CLI 和文档统一为 Rivulet 身份。
3. 添加 Apache-2.0/MIT 双许可证。
4. 添加 `README`、architecture、dependency policy、contributing。
5. 建立 Zig workspace：

```text
rivulet/
  libs/
    core/
    net/
    media/
    formats/
    protocols/
    crypto-transport/
    observability/
  apps/
    rivulet/
  tests/
    golden/
    pcap/
    conformance/
  docs/
```

6. 定义目标矩阵：

```text
Linux x86_64/aarch64: primary
macOS aarch64: development
Windows x86_64: later
```

7. 建立 CI：
   - `zig fmt --check`
   - `zig build test`
   - `zig build -Dtarget=x86_64-linux-gnu`
   - `zig build -Dtarget=aarch64-linux-gnu`
   - `zig build -Dtarget=aarch64-macos`
   - license check
   - forbidden dependency check

### Definition of Done

- 空项目可构建 CLI。
- 无 C/C++ runtime dependency。
- 双许可证文件存在。
- 调研文档入库。
- 测试目录和 golden test 约定确定。

## 3. Phase 1：运行时与媒体内核

### 模块

- `rivulet-net`
- `rivulet-media-core`
- `rivulet-observability`

### 任务

1. 封装 event loop。
2. 封装 TCP/UDP listener/session。
3. 定义 timer、deadline、backpressure。
4. 实现 `Packet`、`BufferPool`、`RefCountBuffer`。
5. 定义 `Frame`、`Track`、`Clock`。
6. 实现 `MediaSource` 与 `Consumer` 订阅。
7. 实现 ring buffer/GOP cache 基础。
8. 实现结构化日志和 panic hook。

### Tests

- buffer reuse/refcount tests；
- slow consumer tests；
- out-of-order timestamp tests；
- keyframe/GOP cache tests；
- event loop shutdown tests；
- socket lifecycle tests。

### Definition of Done

- 不含协议细节的 media pipeline 可跑通。
- 所有协议模块可以 mock frame source 消费 frame。
- 1000 session mock 压测无泄漏。

## 4. Phase 2：自有控制面

### 模块

- `rivulet-server`
- `rivulet-observability`
- `rivulet-config`

### 任务

1. JSON config loader/schema。
2. Rivulet Control API v0。
3. health/capabilities/metrics。
4. Event Envelope。
5. stream registry。
6. session registry。
7. policy check hook。
8. Prometheus text endpoint。

### Tests

- OpenAPI/JSON schema；
- API auth；
- stream lifecycle；
- event ordering；
- metrics consistency。

### Definition of Done

- HTTP API 可创建/查询/删除逻辑 stream。
- 所有状态变化可订阅。
- metrics 与 session registry 一致。

## 5. Phase 3：RTMP/RTSP

### 5.1 RTMP/FLV

任务：

1. RTMP handshake；
2. chunk protocol；
3. AMF0；
4. command message；
5. audio/video message；
6. FLV tag parser/writer；
7. publish/play session；
8. GOP cache；
9. HTTP-FLV delivery。

Tests：

- 外部参考发布端 push；
- 外部参考播放端 play；
- malformed chunk fuzz；
- AMF vector；
- FLV golden files。

### 5.2 RTSP/RTP/RTCP

任务：

1. RTSP parser；
2. OPTIONS/DESCRIBE/SETUP/PLAY/PAUSE/TEARDOWN；
3. SDP builder/parser；
4. RTP depacketizer/packetizer；
5. RTCP SR/RR/SDES/BYE；
6. RTP over TCP interleaved；
7. RTP over UDP；
8. digest/basic auth。

Tests：

- 外部参考播放端；
-真实 camera；
- pcap replay；
- RFC golden packet；
- malformed RTP fuzz。

### Definition of Done

- RTMP 和 RTSP 都能通过同一 Rivulet Stream/Track 模型互通。

## 6. Phase 4：容器与分发

### MP4/fMP4

1. MP4 box reader；
2. MP4 writer；
3. fragmented MP4；
4. CMAF track；
5. recording transaction；
6. crash-safe index。

### MPEG-TS

1. PAT/PMT；
2. PES；
3. PCR/PTS/DTS；
4. H.264/H.265/AAC；
5. TS mux/demux。

### HLS/LLHLS

1. playlist parser/writer；
2. media segment；
3. init segment；
4. sliding window；
5. discontinuity；
6. keyframe-aligned segments；
7. LLHLS partial segment。

### Definition of Done

- 同一 source 可录制 MP4；
- 同一 source 可输出 HLS；
- 断电/异常关闭不会留下不可播放文件；
- HLS 可被独立参考播放端播放。

## 7. Phase 5：低延迟协议

### SRT

1. packet format；
2. handshake；
3. streamid；
4. ACK/NAK；
5. drop policy；
6. TSBPD；
7. encryption later；
8. listener/caller/rendezvous。

### WebRTC

1. STUN；
2. ICE-lite；
3. DTLS；
4. SRTP/SRTCP；
5. SDP offer/answer；
6. RTP/RTCP；
7. WHIP/WHEP；
8. DataChannel later。

### Definition of Done

- 外部参考端 SRT push/play；
- 浏览器 WebRTC play；
- 抓包工具 DTLS/SRTP 验证；
- NACK/TWCC 基本可用；
- malformed packet fuzz。

## 8. Phase 6：安防协议

### GB28181/SIP

1. SIP parser；
2. Register/401 auth；
3. Invite/Ack/Bye；
4. Message；
5. catalog；
6. RTP/PS media。

### ONVIF

1. XML parser；
2. WS-Discovery；
3. GetProfiles；
4. GetStreamUri；
5. Profile S subset。

### Definition of Done

- 真实设备可注册；
- 可发起 invite；
- 可收到 GB28181 media；
- 可通过 ONVIF 发现并拉流。

## 9. Phase 7：生产化

### 稳定性

1. fuzz；
2. soak test；
3. memory leak test；
4. slow consumer；
5. packet storm；
6. connection churn；
7. disk full；
8. cert reload；
9. config reload；
10. crash recovery。

### 性能

1. RTMP publish/play benchmark；
2. RTSP benchmark；
3. HLS reader benchmark；
4. SRT loss recovery；
5. WebRTC handshake cost；
6. zero-copy buffer effect。

### 集群

延后设计，但接口先留：

```text
Stream Lease
Source Lock
Relay Consumer
Control Plane Event
Edge Pull Policy
```

### 发布

1. semantic version；
2. changelog；
3. JSON schema；
4. SBOM；
5. license report；
6. release binary；
7. migration policy。

## 10. 工程纪律

### 10.1 Sans-I/O Rule

所有协议实现分两层：

```text
Connection state machine: bytes/event -> protocol event/action
Transport adapter: loop/socket -> bytes/event
```

不允许协议模块直接调用 socket。

### 10.2 No C Dependency Rule

CI 检查：

```text
src/**/*.zig 不允许 @cImport
仓库不允许新增 .c/.cpp/.S
build.zig 不允许 linkLibC/linkSystemLibrary
```

测试工具中的外部程序不违反此规则。

### 10.3 Dependency Rule

引入依赖必须满足：

1. MIT/Apache/ISC；
2. 纯 Zig；
3. pinned commit；
4. tests pass；
5. 可替换；
6. 可 fork；
7. 不引入完整 server framework；
8. license 记录入库。

### 10.4 Test Rule

每个协议必须有：

1. parser tests；
2. writer tests；
3. golden bytes；
4. malformed input tests；
5. fuzz；
6. state machine tests；
7. interop script；
8. conformance matrix。

### 10.5 Documentation Rule

每个库提供：

1. purpose；
2. public API；
3. ownership model；
4. error model；
5. examples；
6. RFC/spec links；
7. known limitations；
8. compatibility matrix。
