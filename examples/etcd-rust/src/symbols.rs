//! Up-front canonical `SymbolId` declarations shared by the `etcd-rust`
//! host spec, reply proxy, and driver workload.

falsim_test::define_symbols! {
    pub mod sym {
        REPLY_SITE = "etcd.put.reply",
        COMMITTED_REV = "committed_rev",
        READ_REV = "read_rev",
        ETCD_PUT = "etcd-put",
        ETCD_DELETE = "etcd-delete",
        ETCD_COMPACT = "etcd-compact",
        ETCD_REPLY_PARKED = "etcd-reply-parked",
        ETCD_AUDIT_OK = "etcd-audit-ok",
        ETCD_CRASH_RECOVERED = "etcd-crash-recovered",
        ETCD_PARTITION_RECOVERED = "etcd-partition-recovered",
        DELIVERED_WRITE_READABLE = "delivered-write-readable",
        AUDIT_LIVE_MATCHES_MODEL = "audit-live-matches-model",
        AUDIT_COMPACT_RESTART_PRESERVES_KV = "audit-compact-restart-preserves-kv",
        CRASHED_LEADER_WRITE_SURVIVES = "crashed-leader-write-survives",
        PARTITIONED_LEADER_WRITE_SURVIVES = "partitioned-leader-write-survives",
        PARTITIONED_READ_NOT_STALE = "partitioned-read-not-stale",
    }
}
