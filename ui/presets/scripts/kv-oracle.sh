#!/bin/sh
set -eu

export PATH=/falsim/tools/bin:/bin:/usr/bin
OUT="${ANTITHESIS_SDK_LOCAL_OUTPUT:-/dev/falsim}"

# Register Antithesis property catalog at startup.
printf '%s\n' '{"antithesis_assert":{"hit":false,"must_hit":true,"assert_type":"always","condition":false,"id":"server_reachable_after_quiesce","message":"server responds after quiesce"}}' > "$OUT"
printf '%s\n' '{"antithesis_assert":{"hit":false,"must_hit":true,"assert_type":"always","condition":false,"id":"ping_roundtrip_healthy","message":"ping roundtrip stayed healthy"}}' > "$OUT"
printf '%s\n' '{"antithesis_assert":{"hit":false,"must_hit":true,"assert_type":"sometimes","condition":false,"id":"observed_network_fault","message":"observed at least one fault or drop"}}' > "$OUT"
printf '%s\n' '{"antithesis_assert":{"hit":false,"must_hit":true,"assert_type":"reachability","condition":false,"id":"completed_audit_phase","message":"driver reached final audit phase"}}' > "$OUT"
printf '%s\n' '{"antithesis_assert":{"hit":false,"must_hit":false,"assert_type":"reachability","condition":false,"id":"impossible_corruption","message":"corrupt counter never reached"}}' > "$OUT"

# Wait briefly for peer to boot, then signal warm-root readiness.
sleep 0.05
printf '%s\n' '{"antithesis_setup":{"status":"complete","details":{"suite":"kv_fault_lab"}}}' > "$OUT"
echo "ORACLE_SETUP_COMPLETE"

misses=0
hits=0
i=1
while [ "$i" -le 12 ]; do
    if ping -c 1 -W 1 10.0.0.1 >/dev/null 2>&1; then
        hits=$((hits + 1))
        echo "ROUND=$i PING=ok hits=$hits misses=$misses"
    else
        misses=$((misses + 1))
        echo "ROUND=$i PING=miss hits=$hits misses=$misses"
        printf '%s\n' '{"antithesis_assert":{"hit":true,"must_hit":true,"assert_type":"sometimes","condition":true,"id":"observed_network_fault","message":"observed at least one fault or drop"}}' > "$OUT"
    fi

    # Emit numeric guidance tracking consecutive/cumulative misses.
    printf '{"antithesis_guidance":{"guidance_type":"numeric","id":"miss_pressure","message":"miss_pressure","hit":true,"maximize":true,"guidance_data":{"left":%d.0,"right":3.0}}}\n' "$misses" > "$OUT"
    printf '{"antithesis_guidance":{"guidance_type":"boolean","id":"fault_and_recovery","message":"fault_and_recovery","hit":true,"maximize":true,"guidance_data":{"saw_hit":%s,"saw_miss":%s}}}\n' \
        "$([ "$hits" -gt 0 ] && echo true || echo false)" \
        "$([ "$misses" -gt 0 ] && echo true || echo false)" > "$OUT"

    # Trigger a deterministic invariant failure if 3+ pings fail during fault storm.
    if [ "$misses" -ge 3 ]; then
        printf '%s\n' '{"antithesis_assert":{"hit":true,"must_hit":true,"assert_type":"always","condition":false,"id":"ping_roundtrip_healthy","message":"too many consecutive ping misses under nemesis"}}' > "$OUT"
        echo "ORACLE_INVARIANT_VIOLATION misses=$misses"
        exit 1
    else
        printf '%s\n' '{"antithesis_assert":{"hit":true,"must_hit":true,"assert_type":"always","condition":true,"id":"ping_roundtrip_healthy","message":"ping roundtrip stayed healthy"}}' > "$OUT"
    fi

    sleep 0.08
    i=$((i + 1))
done

printf '%s\n' '{"antithesis_assert":{"hit":true,"must_hit":true,"assert_type":"reachability","condition":true,"id":"completed_audit_phase","message":"driver reached final audit phase"}}' > "$OUT"
if ping -c 1 -W 1 10.0.0.1 >/dev/null 2>&1; then
    printf '%s\n' '{"antithesis_assert":{"hit":true,"must_hit":true,"assert_type":"always","condition":true,"id":"server_reachable_after_quiesce","message":"server responds after quiesce"}}' > "$OUT"
    echo "ORACLE_PASS hits=$hits misses=$misses"
    exit 0
else
    printf '%s\n' '{"antithesis_assert":{"hit":true,"must_hit":true,"assert_type":"always","condition":false,"id":"server_reachable_after_quiesce","message":"server unreachable at quiesce"}}' > "$OUT"
    echo "ORACLE_FAIL server unreachable at quiesce"
    exit 1
fi
