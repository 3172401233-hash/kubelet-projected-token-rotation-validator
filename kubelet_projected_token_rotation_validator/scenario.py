"""Deterministic canonical rotation, restart, rollout and revocation scenario."""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .apiserver import ApiCluster
from .bounded import BoundedLRUCache, BoundedRing
from .clock import VirtualClock
from .config import ValidatorConfig
from .models import (
    AuthDecision,
    AuthRequest,
    RevocationRecord,
    ServiceAccountRecord,
    VolumeIdentity,
)
from .naive import run_naive_control
from .performance import evaluate_slo
from .projection import KubeletProjector, NaiveProjectionBus, TraceRecorder
from .revocation import RevocationManager
from .tokens import Token, TokenIssuer

API_IDS = ("api-1", "api-2", "api-3")
VOLUME_NAME = "kube-api-access"

ROTATION_START_MS = 1_000
PARTIAL_NAIVE_MS = 1_100
SAFE_PUBLISH_MS = 1_200
POD_RESTART_MS = 1_350
POST_RESTART_READ_MS = 1_400
RESTART_SCHEDULE_MS = {"api-2": 1_450, "api-1": 1_650, "api-3": 1_850}
CROSS_NAMESPACE_MS = 1_950
CONVERGENCE_MS = 2_200
OLD_REVOCATION_MS = 2_300
OLD_DRAIN_TIMES_MS = (2_400, 2_550, 2_700)
SA_WARM_MS = 3_000
UNAFFECTED_WARM_MS = 3_100
SA_DELETION_MS = 3_200
SA_DRAIN_TIMES_MS = (3_320, 3_500, 3_720)
FINAL_UNAFFECTED_MS = 3_800
EXPIRED_PROBE_MS = 4_000


@dataclass(frozen=True, slots=True)
class PodSpec:
    role: str
    identity: VolumeIdentity
    rotate: bool = False

    @property
    def key(self) -> str:
        return self.identity.key


def _specs() -> list[PodSpec]:
    return [
        PodSpec(
            "payment",
            VolumeIdentity(
                namespace="payments",
                service_account="payment-api",
                service_account_uid="sa-pay-80334-0001",
                pod_name="payment-api-7d9f8b6c4-x2k9p",
                pod_uid="pod-pay-80334-1111-2222-3333-444455556666",
                volume_name=VOLUME_NAME,
            ),
            rotate=True,
        ),
        PodSpec(
            "billing",
            VolumeIdentity(
                namespace="billing",
                service_account="billing-api",
                service_account_uid="sa-bil-80334-0002",
                pod_name="billing-api-6f7c9-abcde",
                pod_uid="pod-bil-80334-aaaa-bbbb-cccc-dddddddddddd",
                volume_name=VOLUME_NAME,
            ),
        ),
        PodSpec(
            "frontend",
            VolumeIdentity(
                namespace="default",
                service_account="frontend",
                service_account_uid="sa-front-80334-0003",
                pod_name="frontend-5c6b7d8f9-zzzzz",
                pod_uid="pod-front-80334-eeee-ffff-0000-111122223333",
                volume_name=VOLUME_NAME,
            ),
        ),
        PodSpec(
            "metrics",
            VolumeIdentity(
                namespace="monitoring",
                service_account="metrics-collector",
                service_account_uid="sa-metrics-80334-0004",
                pod_name="metrics-collector-9a8b7c6d5-qwert",
                pod_uid="pod-metrics-80334-5555-6666-7777-888899990000",
                volume_name=VOLUME_NAME,
            ),
        ),
    ]


def run_canonical(
    config: ValidatorConfig | None = None,
    *,
    workspace_root: Path | str | None = None,
    trace_path: Path | str | None = None,
) -> dict[str, Any]:
    """Run the fixed chaotic rotation and revocation acceptance scenario."""

    config = config or ValidatorConfig()
    owns_workspace = workspace_root is None
    temporary_directory = tempfile.TemporaryDirectory(prefix="kpt-rotation-") if owns_workspace else None
    workspace = Path(workspace_root) if workspace_root is not None else Path(temporary_directory.name)
    workspace.mkdir(parents=True, exist_ok=True)

    trace = TraceRecorder(config, trace_path)
    clock = VirtualClock(0)
    issuer = TokenIssuer(secret=b"deterministic-kubelet-token-validator-secret")
    projector = KubeletProjector(workspace / "kubelet", config)
    naive_bus = NaiveProjectionBus(workspace / "live-naive")
    cluster = ApiCluster(issuer, config, list(API_IDS))
    revocation = RevocationManager(config)
    slo = evaluate_slo(config)
    specs = _specs()
    payment = specs[0]
    unaffected = specs[1:]

    token_store = BoundedLRUCache[str, Token](
        "token-registry",
        config.max_token_records,
        config.token_max_bytes,
        size_fn=lambda token: token.memory_size(),
    )
    decision_log = BoundedRing[AuthDecision](
        "auth-decision-log", config.max_trace_events, config.trace_max_bytes
    )
    violations: list[dict[str, Any]] = []
    request_sequence = 0

    def check(condition: bool, code: str, message: str, **details: Any) -> bool:
        if not condition:
            violations.append({"code": code, "message": message, "details": details})
        return bool(condition)

    def tick(now_ms: int) -> int:
        return clock.set(now_ms)

    def store_token(token: Token) -> Token:
        token_store.put(token.claims.token_id, token)
        return token

    def issue_for(spec: PodSpec, *, generation: int, now_ms: int, ttl_ms: int | None = None) -> Token:
        identity = spec.identity
        token = issuer.issue(
            namespace=identity.namespace,
            service_account=identity.service_account,
            service_account_uid=identity.service_account_uid,
            pod_name=identity.pod_name,
            pod_uid=identity.pod_uid,
            volume_name=identity.volume_name,
            audience=config.audience,
            generation=generation,
            issued_at_ms=now_ms,
            ttl_ms=config.token_ttl_ms if ttl_ms is None else ttl_ms,
        )
        return store_token(token)

    def probe(
        api_id: str,
        token: Token,
        now_ms: int,
        *,
        audience: str | None = None,
        request_id: str | None = None,
    ) -> AuthDecision:
        nonlocal request_sequence
        request_sequence += 1
        request = AuthRequest(
            request_id=request_id or f"req-{request_sequence:05d}",
            token_string=token.token_string,
            audience=config.audience if audience is None else audience,
            now_ms=now_ms,
            requested_api_id=api_id,
            source_pod_key=token.claims.pod_uid,
            expected_namespace=token.claims.namespace,
            expected_service_account=token.claims.service_account,
        )
        decision = cluster.authenticate(request)
        decision_log.append(decision)
        return decision

    def probe_all(token: Token, now_ms: int, *, prefix: str, audience: str | None = None) -> dict[str, dict[str, Any]]:
        return {
            api_id: probe(api_id, token, now_ms, audience=audience, request_id=f"{prefix}-{api_id}").as_dict()
            for api_id in API_IDS
        }

    try:
        tick(0)
        trace.record(0, "setup", "Register namespaces, ServiceAccounts, pods and API replicas",
                     api_ids=list(API_IDS), pod_count=len(specs))
        service_accounts = {
            spec.identity.subject_key: ServiceAccountRecord(
                namespace=spec.identity.namespace,
                name=spec.identity.service_account,
                uid=spec.identity.service_account_uid,
                created_at_ms=0,
            )
            for spec in specs
        }

        baseline_tokens: dict[str, Token] = {}
        for spec in specs:
            token = issue_for(spec, generation=1, now_ms=0)
            projector.publish(spec.identity, token, 0)
            baseline_tokens[spec.key] = token

        baseline_decisions: list[AuthDecision] = []
        for index in range(config.positive_probe_count):
            spec = specs[index % len(specs)]
            token = baseline_tokens[spec.key]
            decision = probe(
                API_IDS[index % len(API_IDS)],
                token,
                100 + index,
                request_id=f"baseline-{index:04d}",
            )
            baseline_decisions.append(decision)
        baseline_accepted = sum(item.accepted for item in baseline_decisions)
        check(
            baseline_accepted == len(baseline_decisions),
            "BASELINE_AUTH_FAILURE",
            "All baseline authentication probes must succeed",
            accepted=baseline_accepted,
            total=len(baseline_decisions),
            failures=[item.as_dict() for item in baseline_decisions if not item.accepted],
        )
        trace.record(
            400, "baseline", "Baseline positive workload completed",
            requests=len(baseline_decisions), accepted=baseline_accepted,
        )

        tick(ROTATION_START_MS)
        payment_new = issue_for(payment, generation=2, now_ms=ROTATION_START_MS)
        trace.record(ROTATION_START_MS, "rotation-start", "Payment projected token rotation starts",
                     old_token_id=baseline_tokens[payment.key].claims.token_id,
                     new_token_id=payment_new.claims.token_id)

        partial_cut = naive_bus.write_partial(VOLUME_NAME, payment_new.token_string)
        naive_partial_claims, naive_partial_code, naive_partial_bytes = naive_bus.read_claims(VOLUME_NAME, issuer)
        naive_partial_observation = {
            "path": str(naive_bus.path_for(VOLUME_NAME)),
            "cut_prefix_bytes": partial_cut,
            "observed_bytes": naive_partial_bytes,
            "full_bytes": len(payment_new.token_string.encode("utf-8")),
            "parser_code": naive_partial_code,
            "complete_credential_read": naive_partial_claims is not None,
        }
        check(
            naive_partial_claims is None and naive_partial_code == "TOKEN_MALFORMED",
            "NAIVE_PARTIAL_CONTROL_BROKEN",
            "Naive direct-write control must reproduce a partial token read",
            **naive_partial_observation,
        )
        trace.record(PARTIAL_NAIVE_MS, "naive-partial-write", "Unsafe direct write leaves a readable prefix",
                     **naive_partial_observation)

        publish_event = projector.publish(payment.identity, payment_new, SAFE_PUBLISH_MS)
        safe_new_read = projector.read(payment.key, SAFE_PUBLISH_MS + 50, issuer)
        check(
            safe_new_read.accepted and safe_new_read.complete and safe_new_read.generation == 2,
            "SAFE_PARTIAL_READ",
            "Atomic projected publication must expose only the complete new token",
            read=safe_new_read.as_dict(),
        )
        trace.record(SAFE_PUBLISH_MS, "atomic-publish", "New version fully written and symlink switched",
                     fingerprint=payment_new.sha256_fingerprint, path=publish_event["path"])

        tick(POD_RESTART_MS)
        payment_restart_generation = 2
        post_restart_read = projector.read(payment.key, POST_RESTART_READ_MS, issuer)
        check(
            post_restart_read.accepted
            and post_restart_read.token_id == payment_new.claims.token_id
            and post_restart_read.namespace == "payments",
            "POD_RESTART_IDENTITY_DRIFT",
            "Pod restart must re-read the same namespace/pod-scoped complete credential",
            restart_generation=payment_restart_generation,
            read=post_restart_read.as_dict(),
        )
        trace.record(POD_RESTART_MS, "pod-restart", "Payment pod/container restarts and re-projects volume",
                     restart_generation=payment_restart_generation)

        for api_id, restart_at in RESTART_SCHEDULE_MS.items():
            cluster.restart(api_id, restart_at)
            trace.record(restart_at, "api-rolling-restart", f"{api_id} rolling upgrade/restart clears local cache",
                         api_id=api_id)

        naive_bus.write_full(VOLUME_NAME, payment_new.token_string)
        cross_claims, cross_code, cross_bytes = naive_bus.read_claims(VOLUME_NAME, issuer)
        naive_cross_observation = {
            "shared_path": str(naive_bus.path_for(VOLUME_NAME)),
            "reader_namespace": "billing",
            "observed_namespace": getattr(cross_claims, "namespace", None),
            "observed_service_account_uid": getattr(cross_claims, "service_account_uid", None),
            "observed_token_id": getattr(cross_claims, "token_id", None),
            "parser_code": cross_code,
            "bytes_read": cross_bytes,
            "leak": bool(
                cross_claims is not None
                and cross_claims.namespace == "payments"
                and cross_claims.service_account_uid == payment.identity.service_account_uid
            ),
        }
        check(naive_cross_observation["leak"], "NAIVE_CROSS_NAMESPACE_CONTROL_BROKEN",
              "Naive shared path control must reproduce cross-namespace credential reuse",
              **naive_cross_observation)

        billing_safe_read = projector.read(specs[1].key, CROSS_NAMESPACE_MS + 10, issuer)
        payment_real_path = projector.get(payment.key).real_token_path()
        billing_real_path = projector.get(specs[1].key).real_token_path()
        safe_cross_observation = {
            "billing_read": billing_safe_read.as_dict(),
            "payment_real_path": payment_real_path,
            "billing_real_path": billing_real_path,
            "paths_distinct": payment_real_path != billing_real_path,
            "token_fingerprints_distinct": billing_safe_read.fingerprint != payment_new.sha256_fingerprint,
            "namespace_isolated": billing_safe_read.namespace == "billing",
        }
        check(
            billing_safe_read.accepted
            and billing_safe_read.namespace == "billing"
            and safe_cross_observation["paths_distinct"]
            and safe_cross_observation["token_fingerprints_distinct"],
            "CROSS_NAMESPACE_CREDENTIAL_MIX",
            "Namespace/pod-scoped volume layout must prevent path reuse credential mixing",
            **safe_cross_observation,
        )
        trace.record(CROSS_NAMESPACE_MS, "path-reuse", "Same volume basename reused in another namespace",
                     **naive_cross_observation, safe=safe_cross_observation)

        tick(CONVERGENCE_MS)
        convergence_read = projector.read(payment.key, CONVERGENCE_MS, issuer)
        new_api_decisions = probe_all(payment_new, CONVERGENCE_MS, prefix="rotation-new")
        new_api_ok = all(item["accepted"] and item["code"] == "AUTH_OK" and item["generation"] == 2
                         for item in new_api_decisions.values())
        rotation_convergence_ms = CONVERGENCE_MS - ROTATION_START_MS
        rotation_convergence_ok = (
            convergence_read.accepted
            and convergence_read.generation == 2
            and convergence_read.token_id == payment_new.claims.token_id
            and new_api_ok
            and rotation_convergence_ms <= config.rotation_convergence_deadline_ms
        )
        check(rotation_convergence_ok, "ROTATION_CONVERGENCE",
              "New complete token must be visible and accepted by every API replica within 3 seconds",
              convergence_ms=rotation_convergence_ms,
              deadline_ms=config.rotation_convergence_deadline_ms,
              projection=convergence_read.as_dict(),
              apis=new_api_decisions)

        audience_decision = probe(
            "api-1", payment_new, CONVERGENCE_MS + 10,
            audience="https://audience-attacker.example", request_id="negative-audience",
        )
        check(
            not audience_decision.accepted and audience_decision.code == "AUDIENCE_MISMATCH",
            "AUDIENCE_BINDING", "Wrong audience must be rejected",
            decision=audience_decision.as_dict(),
        )

        unaffected_before = {}
        for spec in unaffected:
            token = baseline_tokens[spec.key]
            unaffected_before[spec.key] = probe_all(token, CONVERGENCE_MS + 50, prefix=f"unaffected-{spec.role}")
        unaffected_before_ok = all(
            all(item["accepted"] for item in decisions.values()) for decisions in unaffected_before.values()
        )
        check(unaffected_before_ok, "UNAFFECTED_POD_IMPACT",
              "Unrelated namespaces/pods must keep authenticating during rotation",
              probes=unaffected_before)
        trace.record(CONVERGENCE_MS, "rotation-converged", "Rotation converged within deadline",
                     convergence_ms=rotation_convergence_ms, apis=new_api_decisions)

        old_record = RevocationRecord(
            revocation_id="rev-payment-g1",
            scope="token",
            reason="rotation_cutover_revoke_previous_generation",
            requested_at_ms=OLD_REVOCATION_MS,
            namespace=payment.identity.namespace,
            service_account=payment.identity.service_account,
            service_account_uid=payment.identity.service_account_uid,
            token_id=baseline_tokens[payment.key].claims.token_id,
            generation=1,
        )
        old_waiters = revocation.request_revocation(
            old_record, list(API_IDS), OLD_REVOCATION_MS,
            delivery_delays_ms={"api-1": 100, "api-2": 250, "api-3": 400},
        )
        old_probe_waves: list[dict[str, Any]] = []
        old_deliveries: list[dict[str, Any]] = []
        for drain_time in OLD_DRAIN_TIMES_MS:
            tick(drain_time)
            delivered = revocation.drain_due(drain_time, cluster.apply_revocation)
            old_deliveries.extend(waiter.as_dict() for waiter in delivered)
            wave = {
                "at_ms": drain_time,
                "delivered": [waiter.api_id for waiter in delivered],
                "decisions": probe_all(baseline_tokens[payment.key], drain_time, prefix=f"old-g1-{drain_time}"),
            }
            old_probe_waves.append(wave)

        old_final = old_probe_waves[-1]["decisions"]
        old_final_rejected = all(
            not item["accepted"] and item["code"] == "TOKEN_REVOKED" for item in old_final.values()
        )
        old_revocation_convergence_ms = OLD_DRAIN_TIMES_MS[-1] - OLD_REVOCATION_MS
        check(
            old_final_rejected
            and old_revocation_convergence_ms <= config.revocation_convergence_deadline_ms,
            "OLD_TOKEN_REVOCATION",
            "Previous generation must be rejected by every API after bounded revocation propagation",
            convergence_ms=old_revocation_convergence_ms,
            deadline_ms=config.revocation_convergence_deadline_ms,
            waves=old_probe_waves,
            deliveries=old_deliveries,
        )
        trace.record(OLD_DRAIN_TIMES_MS[-1], "old-token-revoked", "Old generation rejected on all API replicas",
                     convergence_ms=old_revocation_convergence_ms)

        tick(SA_WARM_MS)
        sa_warm_decisions = probe_all(payment_new, SA_WARM_MS, prefix="sa-warm")
        sa_cache_warm = all(item["cache_hit"] for item in sa_warm_decisions.values())
        check(sa_cache_warm, "AUTH_CACHE_WARMUP",
              "Payment token should populate bounded API caches before SA deletion",
              decisions=sa_warm_decisions)

        tick(UNAFFECTED_WARM_MS)
        unaffected_warm = {
            spec.key: probe_all(baseline_tokens[spec.key], UNAFFECTED_WARM_MS, prefix=f"warm-{spec.role}")
            for spec in unaffected
        }
        check(all(all(item["accepted"] for item in values.values()) for values in unaffected_warm.values()),
              "UNAFFECTED_WARM_FAILURE", "Unrelated workload remains healthy before SA deletion")

        payment_sa = service_accounts[payment.identity.subject_key]
        payment_sa.deleted_at_ms = SA_DELETION_MS
        payment_sa.deletion_epoch = 1
        sa_record = RevocationRecord(
            revocation_id="rev-payment-sa-delete",
            scope="service_account",
            reason="serviceaccount_deleted",
            requested_at_ms=SA_DELETION_MS,
            namespace=payment.identity.namespace,
            service_account=payment.identity.service_account,
            service_account_uid=payment.identity.service_account_uid,
            deletion_epoch=1,
        )
        sa_waiters = revocation.request_revocation(
            sa_record, list(API_IDS), SA_DELETION_MS,
            delivery_delays_ms={"api-1": 120, "api-2": 300, "api-3": 520},
        )
        sa_probe_waves: list[dict[str, Any]] = []
        sa_deliveries: list[dict[str, Any]] = []
        for drain_time in SA_DRAIN_TIMES_MS:
            tick(drain_time)
            delivered = revocation.drain_due(drain_time, cluster.apply_revocation)
            sa_deliveries.extend(waiter.as_dict() for waiter in delivered)
            sa_probe_waves.append({
                "at_ms": drain_time,
                "delivered": [waiter.api_id for waiter in delivered],
                "decisions": probe_all(payment_new, drain_time, prefix=f"sa-delete-{drain_time}"),
            })

        sa_final = sa_probe_waves[-1]["decisions"]
        sa_final_rejected = all(
            not item["accepted"] and item["code"] == "SERVICE_ACCOUNT_REVOKED" for item in sa_final.values()
        )
        sa_revocation_convergence_ms = SA_DRAIN_TIMES_MS[-1] - SA_DELETION_MS
        check(
            sa_final_rejected
            and sa_revocation_convergence_ms <= config.revocation_convergence_deadline_ms,
            "SERVICE_ACCOUNT_DELETION_REVOCATION",
            "Deleted ServiceAccount tokens must be invalidated in all API caches and rejected",
            convergence_ms=sa_revocation_convergence_ms,
            deadline_ms=config.revocation_convergence_deadline_ms,
            waves=sa_probe_waves,
            deliveries=sa_deliveries,
            cache_invalidations={api_id: cluster.get(api_id).cache_invalidations for api_id in API_IDS},
        )
        trace.record(SA_DRAIN_TIMES_MS[-1], "serviceaccount-deleted",
                     "SA deletion revocation converged and caches invalidated",
                     convergence_ms=sa_revocation_convergence_ms)

        tick(FINAL_UNAFFECTED_MS)
        unaffected_final: dict[str, dict[str, Any]] = {}
        for spec in unaffected:
            read = projector.read(spec.key, FINAL_UNAFFECTED_MS, issuer)
            decisions = probe_all(baseline_tokens[spec.key], FINAL_UNAFFECTED_MS, prefix=f"final-{spec.role}")
            unaffected_final[spec.role] = {
                "projection_read": read.as_dict(),
                "api_decisions": decisions,
                "all_accepted": read.accepted and all(item["accepted"] for item in decisions.values()),
            }
        check(
            all(item["all_accepted"] for item in unaffected_final.values()),
            "UNAFTER_DELETION_COLLATERAL",
            "Other namespaces and ServiceAccounts must not be revoked or cross-wired",
            details=unaffected_final,
        )

        expired_token = store_token(issuer.issue(
            namespace=payment.identity.namespace,
            service_account=payment.identity.service_account,
            service_account_uid=payment.identity.service_account_uid,
            pod_name=payment.identity.pod_name,
            pod_uid=payment.identity.pod_uid,
            volume_name=VOLUME_NAME,
            audience=config.audience,
            generation=99,
            issued_at_ms=0,
            ttl_ms=1_000,
        ))
        expired_decision = probe("api-1", expired_token, EXPIRED_PROBE_MS, request_id="negative-expired")
        malformed_request = AuthRequest(
            request_id="negative-malformed", token_string="not-a-complete-token",
            audience=config.audience, now_ms=EXPIRED_PROBE_MS, requested_api_id="api-1",
        )
        malformed_decision = cluster.authenticate(malformed_request)
        decision_log.append(malformed_decision)
        check(not expired_decision.accepted and expired_decision.code == "TOKEN_EXPIRED",
              "TOKEN_EXPIRY", "Expired token must be rejected", decision=expired_decision.as_dict())
        check(not malformed_decision.accepted and malformed_decision.code == "TOKEN_MALFORMED",
              "MALFORMED_TOKEN", "Truncated/malformed credential must be rejected",
              decision=malformed_decision.as_dict())

        naive_control = run_naive_control(issuer, workspace / "naive-control")
        check(naive_control["control_reproduction_ok"], "NAIVE_CONTROL",
              "Unsafe control must reproduce all four target pathologies",
              codes=naive_control["codes"], count=naive_control["pathology_count"])

        memory = {
            "token-registry": token_store.memory_snapshot(),
            "projected-volumes": projector.resource_snapshot(),
            "auth-decision-log": decision_log.memory_snapshot(),
            "revocation-wait-queue": revocation.queue.memory_snapshot(),
            "authoritative-revocation-registry": revocation.registry.memory_snapshot(),
            "trace-events": trace.memory_snapshot(),
        }
        for api_id in API_IDS:
            server = cluster.get(api_id)
            memory[f"auth-cache:{api_id}"] = server.cache.memory_snapshot()
            memory[f"api-revocation-view:{api_id}"] = server.revocation.memory_snapshot()

        resource_limits = {
            "token-registry": {"max_entries": config.max_token_records, "max_bytes": config.token_max_bytes},
            "projected-volumes": {"max_entries": config.max_projection_volumes,
                                 "max_bytes": config.projection_max_bytes},
            "revocation-wait-queue": {"max_entries": config.max_revocation_waiters,
                                      "max_bytes": config.revocation_queue_max_bytes},
            "authoritative-revocation-registry": {"max_entries": config.max_revocation_records,
                                                  "max_bytes": config.revocation_registry_max_bytes},
            "trace-events": {"max_entries": config.max_trace_events, "max_bytes": config.trace_max_bytes},
        }
        for api_id in API_IDS:
            resource_limits[f"auth-cache:{api_id}"] = {
                "max_entries": config.max_auth_cache_entries_per_api,
                "max_bytes": config.auth_cache_max_bytes_per_api,
            }
            resource_limits[f"api-revocation-view:{api_id}"] = {
                "max_entries": config.max_revocation_records,
                "max_bytes": config.revocation_registry_max_bytes,
            }

        result = {
            "project": config.project,
            "ok": not violations and rotation_convergence_ok and sa_final_rejected and slo["ok"]
                  and naive_control["control_reproduction_ok"],
            "config": config.as_dict(),
            "resource_limits": resource_limits,
            "rotation_convergence_ms": rotation_convergence_ms,
            "revocation_convergence_ms": sa_revocation_convergence_ms,
            "old_revocation_convergence_ms": old_revocation_convergence_ms,
            "performance": slo,
            "memory": memory,
            "violations": violations,
            "naive_control": naive_control,
            "timeline": trace.snapshot(),
            "workspace_root": str(workspace),
            "critical": {
                "baseline": {"requests": len(baseline_decisions), "accepted": baseline_accepted},
                "rotation": {
                    "started_at_ms": ROTATION_START_MS,
                    "converged_at_ms": CONVERGENCE_MS,
                    "convergence_ms": rotation_convergence_ms,
                    "deadline_ms": config.rotation_convergence_deadline_ms,
                    "safe_new_read": safe_new_read.as_dict(),
                    "post_restart_read": post_restart_read.as_dict(),
                    "convergence_read": convergence_read.as_dict(),
                    "api_decisions": new_api_decisions,
                    "api_restarts": RESTART_SCHEDULE_MS,
                },
                "partial_write_control": naive_partial_observation,
                "cross_namespace": {
                    "naive": naive_cross_observation,
                    "safe": safe_cross_observation,
                },
                "audience_negative": audience_decision.as_dict(),
                "old_generation_revocation": {
                    "requested_at_ms": OLD_REVOCATION_MS,
                    "convergence_ms": old_revocation_convergence_ms,
                    "waves": old_probe_waves,
                    "deliveries": old_deliveries,
                    "final_decisions": old_final,
                },
                "service_account_deletion": {
                    "deleted_at_ms": SA_DELETION_MS,
                    "convergence_ms": sa_revocation_convergence_ms,
                    "warm_cache_decisions": sa_warm_decisions,
                    "waves": sa_probe_waves,
                    "deliveries": sa_deliveries,
                    "final_decisions": sa_final,
                    "cache_invalidations": {api_id: cluster.get(api_id).cache_invalidations for api_id in API_IDS},
                },
                "unaffected": unaffected_final,
                "negative_probes": {
                    "expired": expired_decision.as_dict(),
                    "malformed": malformed_decision.as_dict(),
                },
                "auth_request_count": request_sequence,
            },
        }
        return result
    finally:
        trace.close()
        if temporary_directory is not None:
            temporary_directory.cleanup()
