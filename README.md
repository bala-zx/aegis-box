# aegis-box

native windows process sandbox for running untrusted commands and llm tool calls without containers or vms.

## isolation layers
- **job objects & iocp:** enforces hard memory limits, active process count caps, cpu rate ceilings, ui/clipboard restrictions, and asynchronous kernel limit notifications via i/o completion ports.
- **low-integrity restricted token:** strips privileges (`DISABLE_MAX_PRIVILEGE`) and drops the child token to `S-1-16-4096` (`SECURITY_MANDATORY_LOW_RID`), blocking writes to normal user directories and registry hives.
- **AppContainer Network Isolation (`--net-isolate`):** Attaches a capability-less AppContainer security descriptor via `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`, blocking outbound and inbound sockets at the windows filtering platform layer.
- **handle whitelisting:** passes only explicit stdin/stdout/stderr anonymous pipe handles across `CreateProcessAsUserW` using `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
- **scrubbed environment & scratch workspace:** replaces the parent environment with a minimal utf-16 block (`PATH`, `SYSTEMROOT`, `TEMP`) and executes inside an ephemeral low-integrity directory that is deleted on exit.

## build & test
```powershell
cargo build --release
cargo test --test containment