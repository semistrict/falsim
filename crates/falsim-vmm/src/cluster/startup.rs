//! Memoize VM calls, never coordinator decisions. On a speculative run each
//! cached worker must receive exactly the same inputs in exactly the same order.
//! The switch, timers, lookahead and trace commit loop still execute normally.
use super::*;
use bincode::Options;
use std::io::Cursor;

/// The caller can retry with this worker executing live.
#[derive(Debug)]
pub struct StartupMismatch(pub usize);

impl std::fmt::Display for StartupMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "startup input changed for node {}", self.0)
    }
}
impl std::error::Error for StartupMismatch {}

pub const STARTUP_BYTES: usize = 16 << 20;

#[derive(Serialize)]
pub(super) enum Input<'a> {
    Slice(u64, u64, u64, bool, bool),
    Idle(u64),
    Ethernet(&'a [u8]),
    Vsock(u64, &'a [u8]),
    Keyframe,
}

pub(super) enum Journal {
    Record {
        bytes: Vec<u8>,
        limit: usize,
    },
    Replay {
        node: usize,
        bytes: Cursor<Vec<u8>>,
        records: VecDeque<(u64, Vec<u8>)>,
    },
}

impl Journal {
    fn record(&mut self, input: Input<'_>, result: impl Serialize) {
        if let Self::Record { bytes, limit } = self
            && *limit != 0
            && (bincode::serialize_into(&mut *bytes, &(input, result)).is_err()
                || bytes.len() > *limit)
        {
            *limit = 0;
            *bytes = Vec::new();
        }
    }

    fn replay<T: serde::de::DeserializeOwned>(&mut self, input: Input<'_>) -> Result<T> {
        let Self::Replay { node, bytes, .. } = self else {
            unreachable!()
        };
        let expected = bincode::serialize(&input)?;
        let pos = bytes.position() as usize;
        anyhow::ensure!(
            bytes.get_ref().get(pos..pos + expected.len()) == Some(&expected),
            StartupMismatch(*node)
        );
        bytes.set_position((pos + expected.len()) as u64);
        Ok(bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(bytes.get_ref().len() as u64)
            .deserialize_from(bytes)?)
    }
}

impl LiveNode {
    pub(super) fn device_call<T: Serialize + serde::de::DeserializeOwned>(
        &mut self,
        input: Input<'_>,
        live: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        if let Some(j @ Journal::Replay { .. }) = &mut self.startup {
            let (result, meta) = j.replay(input)?;
            self.meta = meta;
            return Ok(result);
        }
        let result = live(self)?;
        if let Some(j) = &mut self.startup {
            j.record(input, (&result, &self.meta));
        }
        Ok(result)
    }
}

impl Cluster {
    /// Start a bounded recording for a fresh fork root. The trace itself is
    /// already stored in the snapshot, so slices only need record counts.
    pub fn record_startup(&mut self) {
        let limit = STARTUP_BYTES / self.nodes.len().max(1);
        for node in &mut self.nodes {
            node.startup = Some(Journal::Record {
                bytes: Vec::new(),
                limit,
            });
        }
    }

    /// Only use on a disposable cluster. Its backing VMs for these nodes
    /// remain at boot until the caller restores the validated keyframes.
    pub fn replay_startup_node(
        &mut self,
        index: usize,
        bytes: Vec<u8>,
        records: Vec<(u64, Vec<u8>)>,
    ) {
        self.nodes[index].startup = Some(Journal::Replay {
            node: index,
            bytes: Cursor::new(bytes),
            records: records.into(),
        });
    }

    pub(super) fn startup_boundary(&mut self) -> Result<()> {
        for node in &mut self.nodes {
            match &mut node.startup {
                Some(j @ Journal::Replay { .. }) => j.replay::<()>(Input::Keyframe)?,
                Some(j) => j.record(Input::Keyframe, ()),
                None => {}
            }
        }
        Ok(())
    }

    /// Require complete consumption, including idle advances and trailing RX.
    pub fn finish_startup(&mut self) -> Result<Option<Vec<Vec<u8>>>> {
        let mut journals = Vec::new();
        for node in &mut self.nodes {
            match node.startup.take() {
                Some(Journal::Replay {
                    node,
                    bytes,
                    records,
                }) => {
                    anyhow::ensure!(
                        bytes.position() == bytes.get_ref().len() as u64 && records.is_empty(),
                        StartupMismatch(node)
                    );
                    journals.push(bytes.into_inner());
                }
                Some(Journal::Record { bytes, limit }) if limit > 0 => journals.push(bytes),
                _ => {}
            }
        }
        Ok((journals.len() == self.nodes.len()).then_some(journals))
    }

    pub(super) fn execute_batch(
        &mut self,
        batch: &[(usize, u64, u64, u64, bool)],
        deadline: Option<Instant>,
        expired: Option<&std::sync::atomic::AtomicBool>,
        obs: &dyn ClusterObserver,
    ) -> Result<Vec<(usize, SliceReply)>> {
        if batch.iter().all(|b| self.nodes[b.0].startup.is_none()) {
            return self.dispatch_batch(batch, deadline, expired, obs);
        }
        let trace = obs.wants_trace_records();
        let mut live = Vec::new();
        let mut replies = Vec::new();
        for &grant @ (i, local, cluster, steps, skip) in batch {
            if let Some(j @ Journal::Replay { .. }) = &mut self.nodes[i].startup {
                // A recorded slice cannot answer a new hardware tracepoint.
                anyhow::ensure!(obs.tracepoints(i).is_none(), StartupMismatch(i));
                let (count, mut reply): (usize, SliceReply) =
                    j.replay(Input::Slice(local, cluster, steps, skip, trace))?;
                let Journal::Replay { records, .. } = j else {
                    unreachable!()
                };
                anyhow::ensure!(count <= records.len(), "truncated startup trace");
                reply.events.records = records.drain(..count).collect();
                replies.push((i, reply));
            } else {
                live.push(grant);
            }
        }
        let executed = self.dispatch_batch(&live, deadline, expired, obs)?;
        for ((i, mut reply), &(_, local, cluster, steps, skip)) in executed.into_iter().zip(&live) {
            if let Some(j) = &mut self.nodes[i].startup {
                let records = std::mem::take(&mut reply.events.records);
                j.record(
                    Input::Slice(local, cluster, steps, skip, trace),
                    (records.len(), &reply),
                );
                reply.events.records = records;
            }
            replies.push((i, reply));
        }
        replies.sort_unstable_by_key(|r| r.0);
        Ok(replies)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_slice_events_keep_the_records_and_serial_layout() -> Result<()> {
        let events = SliceEvents {
            hits: vec![crate::tracepoint::Hit {
                local_ns: 3,
                step: 7,
                pid: 8,
                tid: 9,
                data: "private observation".into(),
            }],
            records: vec![(7, vec![1, 2])],
            serial: vec![(8, b'x')],
        };
        let stored = bincode::serialize(&(&events.records, &events.serial))?;
        assert_eq!(bincode::serialize(&events)?, stored);
        let restored: SliceEvents = bincode::deserialize(&stored)?;
        assert!(restored.hits.is_empty());
        assert_eq!(restored.records, events.records);
        assert_eq!(restored.serial, events.serial);
        Ok(())
    }

    #[test]
    fn startup_requires_ordered_grants_clocks_and_complete_frames() -> Result<()> {
        let mut log = Journal::Record {
            bytes: Vec::new(),
            limit: 1024,
        };
        let broadcast = [0xff; 64];
        log.record(Input::Slice(2, 3, 5, true, true), 17u64);
        log.record(Input::Idle(6), ());
        log.record(Input::Ethernet(&broadcast), false);
        log.record(Input::Vsock(7, b"response"), ());
        log.record(Input::Keyframe, ());
        let Journal::Record { bytes, .. } = log else {
            unreachable!()
        };
        let mut log = Journal::Replay {
            node: 1,
            bytes: Cursor::new(bytes),
            records: VecDeque::new(),
        };
        for changed in [
            Input::Slice(1, 3, 5, true, true),
            Input::Slice(2, 4, 5, true, true),
            Input::Slice(2, 3, 6, true, true),
            Input::Slice(2, 3, 5, false, true),
            Input::Slice(2, 3, 5, true, false),
            Input::Keyframe,
        ] {
            assert_eq!(
                log.replay::<u64>(changed)
                    .unwrap_err()
                    .downcast::<StartupMismatch>()?
                    .0,
                1
            );
        }
        assert_eq!(log.replay::<u64>(Input::Slice(2, 3, 5, true, true))?, 17);
        assert!(log.replay::<()>(Input::Idle(7)).is_err());
        log.replay::<()>(Input::Idle(6))?;
        let mut changed = broadcast;
        changed[63] = 0;
        assert!(log.replay::<bool>(Input::Ethernet(&changed)).is_err());
        assert!(
            log.replay::<bool>(Input::Ethernet(&broadcast[..63]))
                .is_err()
        );
        assert!(!log.replay::<bool>(Input::Ethernet(&broadcast))?);
        assert!(log.replay::<()>(Input::Vsock(8, b"response")).is_err());
        assert!(log.replay::<()>(Input::Vsock(7, b"changed")).is_err());
        log.replay::<()>(Input::Vsock(7, b"response"))?;
        log.replay::<()>(Input::Keyframe)?;
        assert!(log.replay::<()>(Input::Keyframe).is_err());
        Ok(())
    }

    #[test]
    fn oversized_startup_drops_recording() {
        let mut log = Journal::Record {
            bytes: Vec::new(),
            limit: 16,
        };
        log.record(Input::Ethernet(&[0; 64]), true);
        log.record(Input::Keyframe, ());
        assert!(matches!(log, Journal::Record { bytes, limit: 0 } if bytes.is_empty()));
    }
}
