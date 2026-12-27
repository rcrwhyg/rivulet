# ADR 0003: Sans-I/O protocol cores

## Status

Accepted

## Context

Streaming protocols must be testable independently of sockets and event loops.  
Coupling parsers to a specific event-loop backend, `std.Io` or an OS socket
makes conformance testing difficult.

## Decision

Protocol state machines and format codecs must be sans-I/O.

They accept bytes, buffers, timers and abstract events, and return state transitions plus output buffers.  
Transport adapters convert socket and event-loop callbacks into these abstract inputs.

## Consequences

- Protocol logic can be tested from golden bytes and pcap-derived fixtures.
- Multiple transport and event-loop backends can reuse the same protocol core.
- Lifecycle and backpressure must be explicit.
