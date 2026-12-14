# ADR-0003: Minimal Synchronous `ipisd` Event Loop and Cgroup v2 `init.scope` Leaf

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-13

## Context

Production incidents such as Talos `machined #12822` show that embedding async HTTP/TLS/gRPC clients or unbounded heap structures inside PID 1 risks memory leaks and node-wide panics. Additionally, Linux cgroup v2 enforces the *No Internal Process Constraint*: controllers cannot be enabled on `cgroup.subtree_control` at the root cgroup while PID 1 itself resides directly in the root cgroup.

## Decision

1. **Zero Async Runtime in `ipisd`:** `ipisd` uses a synchronous, bounded event loop built directly on safe `rustix` syscall wrappers (`pidfd`, `signalfd`/`timerfd`/`epoll`), a fixed-capacity ring buffer for supervisor events, and zero TLS/Protobuf dependencies.
2. **`init.scope` Root Leaf:** During early bootstrap, `ipisd` creates `/sys/fs/cgroup/init.scope`, migrates PID 1 into `init.scope/cgroup.procs`, and only then writes `+cpu +memory +io +pids` to `/sys/fs/cgroup/cgroup.subtree_control` before spawning System Cotes.

## Consequences

- Keeps `ipisd` RSS stably under the PoC-1 8 MiB ceiling across 1,000+ System Cotis restarts.
- Prevents runtime `EBUSY` failures when initializing cgroup v2 hierarchies.
