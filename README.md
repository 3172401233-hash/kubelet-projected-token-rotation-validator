# kubelet-projected-token-rotation-validator

纯 Python 标准库实现的 Kubelet Projected Service Account Token 轮换一致性与验收器。它用确定性逻辑时钟和真实临时文件系统复现“轮换更新、API Server 多副本滚动升级、Pod 重启、同卷路径跨命名空间复用、ServiceAccount 删除和撤销传播”叠加事故，并强制验证：

- Pod 只能读到完整、签名有效、身份/audience/有效期匹配的当前令牌；
- 令牌文件通过版本目录与符号链接原子切换，读者不会读到半版本；
- 卷路径按 `namespace + ServiceAccount UID + Pod UID + volume name` 隔离，同名 `token` 不会跨命名空间串用；
- 旧 generation 和已删除 ServiceAccount 的令牌在撤销传播截止时间后被所有 API 副本拒绝，认证缓存同步失效；
- 轮换 1200 ms 收敛（闸门 3000 ms），撤销分别在 400 ms / 520 ms 收敛（闸门 1200 ms）；
- 确定性 SLO 模型中受保护认证吞吐为基线的 `0.8869`（要求 `>= 0.85`），P99 比值 `1.0398`（要求 `<= 1.10`）；
- token、投影卷、认证缓存、撤销等待队列、撤销注册表和审计事件环均有条目数与估算字节数硬上限；
- 未受影响的 `billing`、`default/frontend`、`monitoring/metrics` Pod 在轮换和 payments SA 删除后仍正常访问。

本项目不连接真实 Kubernetes、不访问真实 kubelet 目录，也不依赖第三方包。文件原子性测试使用 `tempfile` 创建的临时目录；完整验收会生成 `artifacts/kubelet-projected-token-rotation-report.json`、`artifacts/acceptance-summary.json` 和 `artifacts/trace.jsonl`。

## 题面风险与实现机制

| 题面事故 | 强制不变量 | 关键实现 |
| --- | --- | --- |
| 新 token 文件只写入一部分就被读取 | 稳定路径上只能出现完整旧版本或完整新版本 | `ProjectedVolume.publish()` 先写 `versions/gen-.../token`，`fsync` 后原子替换 `..data` 与 `token` 符号链接；`ProjectedVolume.read()` 再做结构、HMAC、claims 和身份校验 |
| 轮换期间 kubelet 更新 projected token | 轮换有确定时间线、探针和收敛判定 | `scenario.py` 在 `1000ms` 签发 gen2，`1200ms` 原子发布，`2200ms` 检查投影和三个 API 副本 |
| API Server 多副本滚动升级 | 每个副本独立缓存，但共享同一签发密钥和撤销事件 | `ApiCluster` 包含 `api-1/2/3`；`restart()` 清缓存，新请求重新验签；撤销事件逐副本投递 |
| Pod 重启后读到旧凭据或身份漂移 | 卷目录绑定 Pod UID，令牌 claims 绑定 namespace/SA/Pod/volume | `VolumeIdentity.key = namespace/pod_uid/volume_name`；发布和读取都执行 `_assert_identity()` |
| 另一命名空间 Pod 复用相同卷路径读到旧凭据 | 相对文件名 `token` 不是身份；绝对路径和 claims 都必须隔离 | 安全布局为 `<workspace>/pods/<pod-uid>/volumes/<volume>/token`；对照实现 `NaiveProjectionBus` 故意只按 volume name 共享路径并复现泄漏 |
| 旧 token 在某个 API 实例仍被接受 | 撤销后所有副本必须在截止时间内拒绝；缓存不能绕过撤销 | `RevocationManager` + `RevocationWaiter` 有界队列，按延迟逐副本投递；`ApiServer.apply_revocation()` 更新本地撤销视图并删除匹配缓存 |
| 删除 ServiceAccount 后缓存 token 仍可用 | SA 删除产生 service_account 撤销记录，所有 API 缓存中的匹配条目失效 | 剧本在 `3200ms` 删除 payments SA，在 `3320/3500/3720ms` 分波投递，最终三个 API 均返回 `SERVICE_ACCOUNT_REVOKED` |
| audience 不匹配或令牌过期 | 每次认证检查精确 audience、`iat/exp`、签名和撤销状态 | `TokenIssuer`、`ApiServer.authenticate()`；负面探针覆盖错误 audience、过期和截断令牌 |
| 吞吐/P99 退化 | 配对成本模型比较基线和保护路径 | `performance.py` 使用固定伪随机序列，避免共享主机墙钟抖动导致严格 CI 不稳定 |
| 内存无限增长 | 所有主要状态有真实容量上限，溢出有淘汰或拒绝 | `bounded.py` 的 `BoundedLRUCache`、`BoundedQueue`、`BoundedRing` 同时统计条目和估算字节；`pressure.py` 注入超限负载 |

## 目录结构

```text
kubelet_projected_token_rotation_validator/
  config.py          # SLO 截止时间和各类内存硬上限
  clock.py           # 确定性虚拟时钟
  bounded.py         # 有界 LRU、FIFO 队列、事件环和字节记账
  errors.py          # 容量、令牌和投影错误类型
  tokens.py          # compact JWT 风格 claims、HMAC-SHA256 签发/验证
  models.py          # VolumeIdentity、Pod/SA、AuthDecision、Revocation 等模型
  projection.py      # 原子 projected volume、kubelet 注册器、朴素共享路径对照、trace
  revocation.py      # 撤销注册表和每 API 等待队列
  apiserver.py       # 多副本认证、有界认证缓存、撤销失效
  performance.py     # 确定性吞吐/P99 配对模型
  naive.py           # 不安全旧实现，复现四类事故
  pressure.py        # 内存上限和溢出压力剧本
  scenario.py        # 固定混沌轮换端到端剧本
  acceptance.py      # 44 个验收闸门、JSON 报告和摘要
  cli.py             # acceptance/run/pressure/demo 命令
  __main__.py        # python -m 入口
tests/               # 22 个 unittest，全部使用临时目录和内存模型
examples/quickstart.py
scenarios/canonical_projected_token_rotation.json
run_validator.py     # 根目录 CLI 包装
run_checks.sh        # compileall + unittest + acceptance
pyproject.toml
```

## 快速运行

环境要求 Python 3.10+；当前开发环境使用 Python 3.14，仅标准库。

```bash
# 编译、22 个单元测试、完整 44 闸门验收
./run_checks.sh

# 只运行测试
python3 -m unittest discover -s tests -p 'test_*.py' -v

# 运行完整验收并写入 artifacts/
python3 run_validator.py acceptance

# 运行 canonical 剧本并输出精简 JSON
python3 run_validator.py run

# 保留真实文件系统工作区，便于检查原子符号链接布局
python3 run_validator.py run --workspace /tmp/kpt-workspace --report /tmp/kpt-run.json

# 只运行内存压力复现
python3 run_validator.py pressure

# 安装后也可使用模块入口
python3 -m kubelet_projected_token_rotation_validator acceptance
```

## Python API 示例

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from kubelet_projected_token_rotation_validator.scenario import run_canonical
from kubelet_projected_token_rotation_validator.pressure import run_memory_pressure

with TemporaryDirectory() as tmp:
    result = run_canonical(
        workspace_root=Path(tmp) / "workspace",
        trace_path=Path(tmp) / "trace.jsonl",
    )
    assert result["ok"]
    assert result["rotation_convergence_ms"] <= 3000
    assert result["performance"]["throughput_ratio"] >= 0.85
    assert result["performance"]["p99_ratio"] <= 1.10

pressure = run_memory_pressure()
assert pressure["cap_reproduction_ok"]
```

更细粒度的原子发布和认证示例见 `examples/quickstart.py`：

```bash
python3 examples/quickstart.py
```

## 确定性时间线

| 逻辑时间 | 事件 |
| --- | --- |
| `0ms` | 创建 4 个命名空间/Pod/SA，签发并原子发布 gen1；运行 180 次基线认证 |
| `1000ms` | `payments/payment-api` 开始轮换，签发 gen2 |
| `1100ms` | 朴素直接写路径留下 42% 前缀，读者解析为 `TOKEN_MALFORMED` |
| `1200ms` | 安全投影写完新版本并切换 `..data`/`token`；读取得到完整 gen2 |
| `1350–1400ms` | Payment Pod 重启，重新读取同一 Pod UID 作用域中的当前令牌 |
| `1450/1650/1850ms` | `api-2/api-1/api-3` 依次滚动重启并清空认证缓存 |
| `1950ms` | `billing` 复用同名 volume；朴素共享路径泄漏 payments 令牌，安全布局保持隔离 |
| `2200ms` | 收敛探针：投影为 gen2，三个 API 均接受；错误 audience 被拒绝；未受影响 Pod 正常 |
| `2300–2700ms` | 撤销 payment gen1，按 100/250/400ms 延迟投递到三个 API；最终全部返回 `TOKEN_REVOKED` |
| `3000–3100ms` | 用 gen2 预热三个 API 缓存，并检查其他命名空间负载 |
| `3200–3720ms` | 删除 payments SA，撤销记录分波投递；缓存失效，三个 API 最终返回 `SERVICE_ACCOUNT_REVOKED` |
| `3800–4000ms` | billing/frontend/metrics 仍全部通过；过期和截断令牌被拒绝 |

收敛计时从轮换开始 `1000ms` 到新凭据在投影和全部 API 就绪的 `2200ms`，实际为 `1200ms`。撤销传播的“最终副本完成时间 - 撤销请求时间”分别为旧 generation `400ms`、SA 删除 `520ms`。

## 当前验收结果

在本机执行 `./run_checks.sh` 的实际结果：

- `22/22` 个 `unittest` 通过，其中包含 6 线程并发读写原子投影测试；
- 验收闸门 `44/44` 通过，`verdict=PASS`；
- 轮换收敛 `1200ms <= 3000ms`；
- 旧 generation 撤销收敛 `400ms <= 1200ms`；SA 删除撤销收敛 `520ms <= 1200ms`；
- 确定性 SLO：吞吐比值 `0.886883 >= 0.85`，P99 比值 `1.039773 <= 1.10`；
- 朴素对照完整复现 4 类病理：`PARTIAL_TOKEN_READ`、`CROSS_NAMESPACE_PATH_REUSE`、`STALE_OLD_TOKEN_ACCEPTED_AFTER_REVOCATION`、`SA_DELETION_CACHE_STILL_ACCEPTED`；
- 压力剧本确认撤销等待队列条目溢出、token 字节预算溢出和撤销队列字节预算溢出均被拒绝，所有结构峰值不超过上限。

Canonical 剧本中的实际资源记账峰值（估算字节）：

| 资源 | 峰值条目 / 上限 | 峰值字节 / 上限 |
| --- | ---: | ---: |
| `token-registry` | 6 / 4096 | 7,737 / 8,388,608 |
| `projected-volumes` | 4 / 512 | 2,474 / 16,777,216 |
| `auth-decision-log` | 234 / 4096 | 29,952 / 8,388,608 |
| `revocation-wait-queue` | 3 / 1024 | 1,620 / 4,194,304 |
| `authoritative-revocation-registry` | 2 / 4096 | 683 / 8,388,608 |
| `auth-cache:api-*` | 4–5 / 1024 | 1,728–2,157 / 4,194,304 |
| `api-revocation-view:api-*` | 2 / 4096 | 683 / 8,388,608 |
| `trace-events` | 13 / 4096 | 6,266 / 8,388,608 |

压力模式使用小容量配置，例如 token 16 条/4 KiB、投影卷 16 条/4 KiB、每 API 认证缓存 32 条/4 KiB、撤销等待队列 16 条/4 KiB；注入超量数据后 LRU/事件环按上限淘汰，硬队列和单记录字节预算直接抛出 `CapacityExceeded`。

## 内存上限配置

默认值位于 `config.py`，可通过修改 `ValidatorConfig` 或在测试中注入更小配置调整：

| 结构 | 默认条目上限 | 默认字节上限 | 溢出策略 |
| --- | ---: | ---: | --- |
| token registry | 4,096 | 8 MiB | LRU 淘汰 |
| projected volumes | 512 | 16 MiB | LRU 淘汰 |
| 每 API auth cache | 1,024 | 4 MiB | LRU 淘汰 |
| revocation wait queue | 1,024 | 4 MiB | 硬拒绝并计数 |
| revocation registry | 4,096 | 8 MiB | LRU 淘汰 |
| trace/event ring | 4,096 | 8 MiB | 最旧事件淘汰 |
| API replicas | 8 | — | 启动配置校验 |

字节数是对字符串、bytes、dataclass `memory_size()` 和容器元数据的保守估算，用于回归口径和容量闸门；它不是对 Python RSS 的实测。真实落地时可把这些计数映射为 Go map/`container/list`、SQLite 表、有界 LRU 或带容量的消息队列，并补充 `runtime.MemStats`/容器 cgroup 指标。

## 设计取舍与生产映射

- **原子文件发布**：真实 Kubernetes projected volume 使用 `..data` 时间戳目录和符号链接切换；本项目在临时文件系统中实现同一协议，并用并发读者测试验证。生产 kubelet 自身已使用原子替换；应用仍应把 token 当作不透明完整文件，不要自行 `truncate + write`。
- **身份作用域**：仅按挂载路径中的 `token` 文件名查找是错误的；正确作用域必须包含 Pod UID、volume 名称、namespace 和 ServiceAccount，并由 TokenRequest claims 再绑定。
- **撤销传播**：认证缓存可以降低 API 负载，但缓存键不能只依赖 token 字符串；缓存条目必须带撤销版本/SA 删除版本，并在 watch 到撤销事件时主动失效。安全关键撤销队列应持久化或提供背压/重试，不能在容量满时静默丢弃。
- **多副本滚动升级**：新 API 副本可以有冷缓存，但必须验证签名、audience、有效期和本地撤销视图；滚动顺序和事件投递延迟应纳入收敛 SLO。
- **性能验证**：本仓库的严格闸门使用确定性操作成本模型，适合离线回归；若要验证真实集群，应在固定规格节点上使用 `kubectl`/压测工具采集 P50/P99、QPS、API Server CPU/内存和撤销传播时延，并将本仓库的闸门作为协议正确性基线。

## 安全边界

这是一个可执行的协议模型和回归验证器，不是 Kubernetes 控制器或可直接部署的 Admission/API 组件。它使用固定测试 HMAC 密钥模拟签发器；不要把该密钥、令牌字符串或报告中的测试标识用于真实集群。所有文件读写都发生在测试创建的临时目录或显式 `--workspace` 目录中。
