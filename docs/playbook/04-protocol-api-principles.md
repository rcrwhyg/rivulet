# Rivulet 自有协议与 API 设计原则

## 1. 命名原则

- 内部项目名：Rivulet。
- 控制协议：**Rivulet Control API**。
- 事件协议：**Rivulet Event Envelope**。
- 媒体内核模型：**Rivulet Media Model**。
- 外部标准协议保持原名：RTSP、RTMP、HLS、WebRTC、SRT、GB28181。

Rivulet API 使用独立的资源、错误和事件模型，不照搬其他产品的 API 命名或
配置结构。

## 2. 资源模型

### 2.1 Core Resource

```text
Tenant
Namespace
Stream
Track
Session
Consumer
Policy
Event
```

### 2.2 StreamKey

建议概念模型：

```json
{
  "tenant": "default",
  "namespace": "live",
  "stream_id": "camera-lobby-01"
}
```

URL 层可简化为：

```text
/{tenant}/{namespace}/{stream_id}
```

但内部不得假设只有 `app/stream` 两段。

### 2.3 Track

```json
{
  "track_id": "v0",
  "kind": "video",
  "codec": "h264",
  "clock_rate": 90000,
  "payload_format": "rtp-h264",
  "private_data": "..."
}
```

### 2.4 Session

```json
{
  "session_id": "...",
  "role": "source|consumer",
  "protocol": "rtmp|rtsp|webrtc|srt|gb28181",
  "state": "connecting|ready|live|draining|closed|failed",
  "policy": { ... }
}
```

## 3. 控制面协议

### 3.1 传输

第一版使用：

```text
HTTP/1.1 + JSON
SSE or WebSocket for events
```

后续可增加 Unix socket、本地 IPC、gRPC-like 二进制协议。

### 3.2 版本

```text
/v0/
```

v0 允许破坏性变更，但每个 minor 应记录兼容性。

### 3.3 最小 API 面

```text
GET  /v0/health
GET  /v0/capabilities
GET  /v0/streams
POST /v0/streams
GET  /v0/streams/{stream_id}
PATCH /v0/streams/{stream_id}
DELETE /v0/streams/{stream_id}
GET  /v0/streams/{stream_id}/tracks
GET  /v0/streams/{stream_id}/sessions
POST /v0/streams/{stream_id}/consumers
DELETE /v0/sessions/{session_id}
GET  /v0/events
GET  /v0/metrics
```

不要照搬任何现有项目的 API 名称。以上只是 Rivulet 自身最小模型，进入实现前再正式定稿。

### 3.4 错误模型

所有错误使用 JSON：

```json
{
  "error": {
    "code": "STREAM_NOT_FOUND",
    "message": "stream does not exist",
    "retryable": false,
    "trace_id": "..."
  }
}
```

错误码命名必须稳定、协议无关。

### 3.5 事件模型

建议采用类 CloudEvents envelope，但不绑定任何项目：

```json
{
  "specversion": "0.1",
  "id": "uuid",
  "time": "2026-11-28T00:00:00Z",
  "type": "rivulet.stream.ready",
  "subject": "default/live/camera-lobby-01",
  "data": {
    "tracks": ["v0", "a0"]
  }
}
```

基础事件：

```text
rivulet.stream.created
rivulet.stream.ready
rivulet.stream.live
rivulet.stream.idle
rivulet.stream.closing
rivulet.stream.closed
rivulet.track.ready
rivulet.session.opened
rivulet.session.closed
rivulet.session.failed
rivulet.policy.denied
rivulet.record.started
rivulet.record.completed
```

## 4. 配置协议

Rivulet 不使用 INI 作为第一公民配置。

使用 JSON：

```json
{
  "version": 0,
  "server": {
    "id": "rivulet-1",
    "data_dir": "./data"
  },
  "control": {
    "http": { "listen": "[::]:8600" }
  },
  "ingest": {
    "rtmp": { "listen": "[::]:1935" },
    "rtsp": { "listen": "[::]:554" },
    "srt": { "listen": "[::]:9710" }
  },
  "delivery": {
    "hls": { "enabled": true },
    "webrtc": { "enabled": false }
  },
  "policy": {
    "publish": { "allow": ["local"] },
    "subscribe": { "allow": ["any"] }
  }
}
```

原因：

- API、config、event 全部使用 JSON，降低模型分叉；
- 避免 INI 表达复杂 policy；
- JSON 可直接 schema 化。

## 5. 外部协议接入原则

### 5.1 RTSP

RTSP adapter 负责标准协议，不把 RTSP session 直接暴露为内核对象。

标准 endpoint：

```text
rtsp://host/{tenant}/{namespace}/{stream_id}
rtsps://host/{tenant}/{namespace}/{stream_id}
```

### 5.2 RTMP

RTMP adapter 只把 RTMP app/stream 映射到 StreamKey：

```text
rtmp://host/{namespace}/{stream_id}
```

可增加 publish token，但不复刻任何项目的鉴权参数语义。

### 5.3 SRT

SRT 使用 `streamid` 承载 Rivulet StreamKey 与 role：

```text
srt://host:port?streamid=rivulet/{tenant}/{namespace}/{stream_id}?role=publisher
```

具体编码进入 spec 后再定稿。

### 5.4 WebRTC

第一版支持标准化 WHIP/WHEP 或 Rivulet signaling。

推荐：

```text
POST /v0/whip/{stream_id}
POST /v0/whep/{stream_id}
```

ICE/DTLS/SRTP 细节对 API 层不可见。

### 5.5 GB28181

GB28181 是标准协议，但 Rivulet 内部仍生成独立 Session：

```text
GB28181 Session -> Rivulet Source -> Stream/Track -> Consumers
```

不把 GB28181 ID 作为全局 StreamId。

## 6. API 稳定性规则

1. v0 不承诺稳定。
2. v1 承诺 API JSON schema 兼容。
3. 删除字段先标记 deprecated。
4. 所有 response 可解析为已知 schema。
5. 所有 state 变化产生事件。
6. 所有 session 可通过 id 关联日志与 metrics。
7. 所有 protocol adapter 不直接写 server 全局状态。

## 7. Codec/Capability

Rivulet 第一版只支持 passthrough codec：

```text
video: H.264, H.265
audio: AAC, Opus, G.711A, G.711U
optional: VP8, VP9, AV1, JPEG, MP2
```

不支持 transcode。

Capability 必须显式暴露：

```json
{
  "protocols": ["rtmp", "rtsp", "hls", "http-ts"],
  "codecs": ["h264", "aac", "opus"],
  "features": ["gop-cache", "recording-mp4", "events"]
}
```

## 8. 安全模型

- publish/subscribe 显式 policy；
- token 与 session 绑定；
- API secret 不复用 ingest token；
- 每个 listener 可独立 policy；
- TLS 证书与 DTLS 证书分离；
- 默认拒绝；
- 审计事件必须包含 actor/session/resource/outcome。
