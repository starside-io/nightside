// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Uploading a sealed message file to a drop (spec/carriers/http.md H24
//! to H27): open with the header, send the chunks the drop does not hold,
//! up to [`IN_FLIGHT`] at once (decision 56), and commit with part 0.
//!
//! Every request goes through the run's [`Client`], so through Tor every
//! one of them carries the run's SOCKS pair: one circuit for the whole
//! upload (spec/carriers/onion.md O3). Each request is retried on a broken
//! connection and on 429, 500, 502, 503 and 504 ([`Client::send_retrying`]).
//! A 409 `conflict` on a chunk ends the upload: another party filled that
//! slot, and the message can no longer be completed (H23). A 404 on a
//! chunk or the commit means the upload expired (decision 59): it is
//! opened again, which starts a new, empty upload of the same message
//! (H27, "The upload itself (it expired)").

use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};

use nightside_carriers::http::{
    ClientError, ErrorCode, UploadState, read_upload_chunk, read_upload_commit, read_upload_state,
    upload_chunk_request, upload_commit_request, upload_open_request,
};
use nightside_core::{EnvelopeId, FULL, Header, sealed_chunk_len};

use crate::cmd_seal::SHOW_PROGRESS;
use crate::envfile::{EnvelopeFile, read_at};
use crate::error::CliError;
use crate::net::{self, Client};
use crate::progress::Progress;
use crate::{Io, mem, note};

/// The most chunk requests of one upload in flight (H25, decision 56).
pub(crate) const IN_FLIGHT: usize = 4;

/// The most times an upload is opened in one run: after a 404 (expired)
/// or a 409 `incomplete`, it is opened again.
const ROUNDS: usize = 4;

/// The largest upload state read: one bit per chunk.
const STATE_MAX: u64 = 1 << 20;

/// Why an upload did not complete.
pub(crate) enum UploadError {
    /// A 409 `conflict`: the message can never be completed.
    Conflict(CliError),
    /// The drop refused the open or the commit with a 4xx other than 429
    /// (H24, H26): sending again changes nothing.
    Refused(CliError),
    /// Anything else: it can be resumed.
    Other(CliError),
}

impl UploadError {
    /// The error, whatever the kind.
    pub(crate) fn into_error(self) -> CliError {
        match self {
            Self::Conflict(e) | Self::Refused(e) | Self::Other(e) => e,
        }
    }
}

/// Whether a status error is a refusal that sending again would not
/// change: a 4xx other than 429.
fn refusal(e: &ClientError) -> bool {
    matches!(e, ClientError::Status { status, .. } if (400..500).contains(status) && *status != 429)
}

impl From<CliError> for UploadError {
    fn from(e: CliError) -> Self {
        Self::Other(e)
    }
}

/// Why sending the chunks stopped.
enum Stop {
    /// 404: the upload is gone (expired); open it again.
    Expired,
    /// 409 `conflict` on this chunk: fatal for the message.
    Conflict(u64, u64),
    /// Anything else: the run fails, and the upload can be resumed.
    Failed(CliError),
}

/// What an error status of the drop says, as one clause.
fn status_text(e: ClientError) -> String {
    match e {
        ClientError::Status {
            status: 404,
            code: _,
        } => "status 404: the drop takes no uploads, or does not know this one".to_owned(),
        ClientError::Status {
            status: 413,
            code: _,
        } => "status 413: the message is over the drop's message cap".to_owned(),
        ClientError::Status {
            status: 503,
            code: Some(ErrorCode::Full),
        } => "status 503, error full: the drop has no room for it now".to_owned(),
        other => other.to_string(),
    }
}

/// Opens (or reopens) the upload of the message whose header is
/// `header_bytes` at `addr` (H24) and returns its state.
pub(crate) fn open(
    client: &Client,
    addr: &str,
    header_bytes: &[u8],
    header: &Header,
) -> Result<UploadState, UploadError> {
    let reply = client.send_retrying(&|| Ok(upload_open_request(addr, header_bytes)), STATE_MAX)?;
    read_upload_state(reply.status, &reply.body, header).map_err(|e| {
        let refused = refusal(&e);
        let error = CliError::failure(format!(
            "the drop refused to open the upload ({})",
            status_text(e)
        ));
        if refused {
            UploadError::Refused(error)
        } else {
            UploadError::Other(error)
        }
    })
}

/// The bytes still to send: the sum of the sealed lengths of `missing`.
fn missing_bytes(header: &Header, missing: &[(u64, u64)]) -> u64 {
    missing
        .iter()
        .filter_map(|&(part, index)| {
            let padded = header.sizes.get(usize::try_from(part - 1).ok()?)?;
            sealed_chunk_len(*padded, index).ok()
        })
        .map(|n| n as u64)
        .sum()
}

/// Uploads the sealed message at `path` to `addr` and commits it. On
/// success the drop holds the message; the caller removes the file. Any
/// error leaves the upload to resume, except a conflict, which says so.
pub(crate) fn upload(
    client: &Client,
    addr: &str,
    path: &Path,
    resuming: bool,
    io: &mut Io<'_>,
) -> Result<EnvelopeId, UploadError> {
    let file = EnvelopeFile::open(path)?;
    let id = EnvelopeId::from_header_bytes(file.header_bytes())
        .map_err(|e| CliError::failure(format!("cannot read the sealed message: {e}")))?;
    let header = file.header().clone();
    let total = file.len();
    let mut progress = Progress::new("uploading", total, total > SHOW_PROGRESS);
    for round in 0..ROUNDS {
        let state = open(client, addr, file.header_bytes(), &header)?;
        client.warn_no_auth(io)?;
        let missing: Vec<(u64, u64)> = state.missing(&header.sizes).collect();
        let to_send = missing_bytes(&header, &missing);
        let all = missing_bytes(
            &header,
            &UploadState::empty(&header.sizes, 0)
                .map(|s| s.missing(&header.sizes).collect::<Vec<_>>())
                .unwrap_or_default(),
        );
        if round == 0 && resuming && to_send == all && all > 0 {
            note(
                io,
                "the drop holds none of this upload's chunks (it expired 24 to 25 hours after it was opened, or none arrived); sending all of them",
            )?;
        }
        if round == 0 && to_send < all {
            note(
                io,
                &format!(
                    "the drop already holds {} of {all} bytes of chunks; sending the rest",
                    all - to_send
                ),
            )?;
        }
        let mut done = total - to_send;
        progress.update(done, io)?;
        match put_all(
            client,
            addr,
            &id,
            path,
            &file,
            missing,
            &mut done,
            &mut progress,
            io,
        ) {
            Ok(()) => {}
            Err(Stop::Expired) => {
                progress.finish(io)?;
                note(
                    io,
                    "the upload expired on the drop (24 to 25 hours after it was opened); opening it again and sending every chunk",
                )?;
                continue;
            }
            Err(Stop::Conflict(part, index)) => {
                progress.finish(io)?;
                return Err(UploadError::Conflict(conflict(&id, part, index)));
            }
            Err(Stop::Failed(e)) => {
                progress.finish(io)?;
                return Err(e.into());
            }
        }
        progress.finish(io)?;
        let part0 = file.part0();
        let reply = client.send_retrying(
            &|| {
                upload_commit_request(addr, &id, part0)
                    .map_err(|e| CliError::failure(format!("cannot build the commit: {e}")))
            },
            net::EMPTY_MAX,
        )?;
        match read_upload_commit(reply.status, &reply.body) {
            Ok(()) => return Ok(id),
            Err(ClientError::Status { status: 404, .. }) => {
                note(
                    io,
                    "the upload expired on the drop before the commit; opening it again",
                )?;
            }
            Err(ClientError::Status {
                status: 409,
                code: Some(ErrorCode::Incomplete),
            }) => {
                note(
                    io,
                    "the drop says a chunk is missing; opening the upload again to send it",
                )?;
            }
            Err(e) => {
                let refused = refusal(&e);
                let error =
                    CliError::failure(format!("the drop refused the commit ({})", status_text(e)));
                return Err(if refused {
                    UploadError::Refused(error)
                } else {
                    UploadError::Other(error)
                });
            }
        }
    }
    Err(CliError::failure(format!(
        "the upload did not complete after opening it {ROUNDS} times; run the same resume again later"
    ))
    .into())
}

fn conflict(id: &EnvelopeId, part: u64, index: u64) -> CliError {
    CliError::failure(format!(
        "the drop already holds other bytes for chunk {index} of part {part} of message {} (409 conflict): someone who saw this upload's id filled that slot first, so this message can never be completed; seal and send it again as a new message",
        id.to_base32()
    ))
}

/// Sends every chunk of `missing`, at most [`IN_FLIGHT`] at once, each
/// worker reading its chunks from its own handle on `path`. Progress and
/// every other output stay on this thread.
#[allow(clippy::too_many_arguments)]
fn put_all(
    client: &Client,
    addr: &str,
    id: &EnvelopeId,
    path: &Path,
    file: &EnvelopeFile,
    missing: Vec<(u64, u64)>,
    done: &mut u64,
    progress: &mut Progress,
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    if missing.is_empty() {
        return Ok(());
    }
    let workers = IN_FLIGHT.min(missing.len());
    let queue = Mutex::new(missing.into_iter().collect::<VecDeque<_>>());
    let stop = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel::<Result<u64, Stop>>();
    std::thread::scope(|s| {
        for _ in 0..workers {
            let tx = tx.clone();
            let (queue, stop) = (&queue, &stop);
            s.spawn(move || {
                let result = worker(client, addr, id, path, file, queue, stop, &tx);
                if let Err(e) = result {
                    let _ = tx.send(Err(e));
                }
            });
        }
        drop(tx);
        let mut first: Option<Stop> = None;
        for event in rx {
            match event {
                Ok(bytes) => {
                    *done += bytes;
                    if let Err(e) = progress.update(*done, io) {
                        stop.store(true, Ordering::Relaxed);
                        first.get_or_insert(Stop::Failed(e));
                    }
                }
                Err(e) => {
                    stop.store(true, Ordering::Relaxed);
                    // A conflict is the most precise reason to report.
                    if first.is_none() || matches!(e, Stop::Conflict(..)) {
                        first = Some(e);
                    }
                }
            }
        }
        let _ = client.warn_no_auth(io);
        first.map_or(Ok(()), Err)
    })
}

/// One sender: takes the next missing chunk until none is left or another
/// worker stopped, reads it, sends it, and reports its length.
#[allow(clippy::too_many_arguments)]
fn worker(
    client: &Client,
    addr: &str,
    id: &EnvelopeId,
    path: &Path,
    file: &EnvelopeFile,
    queue: &Mutex<VecDeque<(u64, u64)>>,
    stop: &AtomicBool,
    tx: &mpsc::Sender<Result<u64, Stop>>,
) -> Result<(), Stop> {
    let mut handle = std::fs::File::open(path).map_err(|e| {
        Stop::Failed(CliError::failure(format!(
            "cannot read {}: {e}",
            path.display()
        )))
    })?;
    let mut buf = Vec::with_capacity(FULL);
    let _buf_held = mem::hold(FULL);
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let next = queue.lock().ok().and_then(|mut q| q.pop_front());
        let Some((part, index)) = next else {
            return Ok(());
        };
        let (offset, len) = file.chunk_place(part, index).map_err(Stop::Failed)?;
        read_at(&mut handle, offset, len, &mut buf).map_err(Stop::Failed)?;
        // The request body is a second copy of the chunk while it is sent.
        let _request_held = mem::hold(len);
        let reply = client
            .send_retrying(
                &|| Ok(upload_chunk_request(addr, id, part, index, &buf)),
                net::EMPTY_MAX,
            )
            .map_err(Stop::Failed)?;
        match read_upload_chunk(reply.status, &reply.body) {
            Ok(()) => {
                let _ = tx.send(Ok(len as u64));
            }
            Err(ClientError::Status {
                status: 409,
                code: Some(ErrorCode::Conflict),
            }) => return Err(Stop::Conflict(part, index)),
            Err(ClientError::Status { status: 404, .. }) => return Err(Stop::Expired),
            Err(e) => {
                return Err(Stop::Failed(CliError::failure(format!(
                    "the drop refused chunk {index} of part {part} ({})",
                    status_text(e)
                ))));
            }
        }
    }
}
