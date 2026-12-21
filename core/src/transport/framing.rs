use std::io::SeekFrom;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

use crate::cdc::{CHUNK_RECORD_HEADER_LEN, ChunkHash};
use crate::protocol::{self, BulkHeader, FrameError, MAX_CONTROL_FRAME, ProtocolMessage};
#[cfg(any(test, feature = "test-support"))]
use crate::transfer::BulkTransfer;
use crate::transfer::{BulkSource, PreparedBulk, ReceiveBulkJob, ReceiveBulkOutcome};

use super::{Connection, RecvStream, SendStream, TransportError, stream_err};

/// Chunk size used when streaming a regular file over a bulk stream.
const STREAM_BULK_CHUNK: usize = 256 * 1024;
/// Buffer size used while copying incoming bulk chunks to a sink or stage file.
const COPY_BUF_SIZE: usize = 64 * 1024;
/// Read chunk size for control stream framing.
const CONTROL_READ_CHUNK: usize = 8192;
/// Capacity threshold above which an emptied control buffer shrinks back down.
const CONTROL_SHRINK_CAP: usize = 64 * 1024;

pub async fn open_control(conn: &Connection) -> Result<(SendStream, ControlReader), TransportError> {
    let (send, recv) = conn.open_bi().await?;
    Ok((send, ControlReader::new(recv)))
}

pub async fn accept_control(
    conn: &Connection,
) -> Result<(SendStream, ControlReader), TransportError> {
    let (send, recv) = conn.accept_bi().await?;
    Ok((send, ControlReader::new(recv)))
}

pub async fn write_frame(
    send: &mut SendStream,
    msg: &ProtocolMessage,
) -> Result<(), TransportError> {
    let bytes = match protocol::encode_control(msg) {
        Ok(bytes) => bytes,
        Err(err) => {
            log::warn!("encode_control failed ({err}) for {}", control_summary(msg));
            return Err(TransportError::Frame(err));
        }
    };
    send.write_all(&bytes).await
}

pub async fn read_frame(recv: &mut ControlReader) -> Result<ProtocolMessage, TransportError> {
    recv.read_control().await
}

async fn write_bulk_bytes<W: AsyncWrite + Unpin>(
    send: &mut W,
    header: &BulkHeader,
    bytes: &[u8],
    chunk_size: usize,
) -> Result<(), TransportError> {
    if bytes.len() as u64 != header.size {
        return Err(TransportError::Frame(FrameError::BodySize {
            got: bytes.len() as u64,
            want: header.size,
        }));
    }
    let header_bytes = protocol::bulk_header_frame(header)?;
    send.write_all(&header_bytes).await.map_err(stream_err)?;
    for chunk in bytes.chunks(chunk_size) {
        send.write_all(&(chunk.len() as u32).to_be_bytes())
            .await
            .map_err(stream_err)?;
        send.write_all(chunk).await.map_err(stream_err)?;
    }
    Ok(())
}

/// Stream a prepared bulk transfer (in-memory bytes or an open `File`) over a
/// new unidirectional bulk stream in bounded chunks.
pub async fn write_bulk_stream(
    conn: &Connection,
    prepared: PreparedBulk,
) -> Result<(), TransportError> {
    let mut send = conn.open_uni().await?;
    match write_bulk_stream_into(&mut send, prepared).await {
        Ok(()) => {
            send.flush().await.map_err(stream_err)?;
            send.finish()
        }
        Err(err) => {
            let _ = send.reset(0);
            Err(err)
        }
    }
}

async fn write_bulk_stream_into<W: AsyncWrite + Unpin>(
    send: &mut W,
    prepared: PreparedBulk,
) -> Result<(), TransportError> {
    let PreparedBulk { header, body } = prepared;
    match body {
        BulkSource::Bytes(bytes) => {
            write_bulk_bytes(send, &header, &bytes, STREAM_BULK_CHUNK).await
        }
        BulkSource::FileChunks { file: std_file, ranges } => {
            let header_bytes = protocol::bulk_header_frame(&header)?;
            send.write_all(&header_bytes).await.map_err(stream_err)?;
            let mut file = tokio::fs::File::from_std(std_file);
            let mut buf = Vec::new();
            let mut written = 0u64;
            for (hash, offset, len) in ranges {
                file.seek(SeekFrom::Start(offset))
                    .await
                    .map_err(stream_err)?;
                buf.resize(len as usize, 0);
                file.read_exact(&mut buf).await.map_err(stream_err)?;
                let record_len = CHUNK_RECORD_HEADER_LEN + len as usize;
                send.write_all(&(record_len as u32).to_be_bytes())
                    .await
                    .map_err(stream_err)?;
                send.write_all(hash.as_bytes()).await.map_err(stream_err)?;
                send.write_all(&len.to_be_bytes())
                    .await
                    .map_err(stream_err)?;
                send.write_all(&buf).await.map_err(stream_err)?;
                written += record_len as u64;
            }
            if written != header.size {
                return Err(TransportError::Frame(FrameError::BodySize {
                    got: written,
                    want: header.size,
                }));
            }
            Ok(())
        }
    }
}

/// Acquire a concurrency permit before accepting the next unidirectional bulk
/// stream. Cancel-safe: if dropped while waiting for `accept_uni`, the permit
/// is released immediately.
pub async fn accept_bulk_with_permit(
    conn: &Connection,
    sem: &Arc<tokio::sync::Semaphore>,
) -> Result<(RecvStream, tokio::sync::OwnedSemaphorePermit), TransportError> {
    let permit = sem
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| TransportError::Closed)?;
    let recv = conn.accept_uni().await?;
    Ok((recv, permit))
}

pub async fn read_bulk_header(recv: &mut RecvStream) -> Result<BulkHeader, TransportError> {
    read_bulk_header_from(recv).await
}

async fn read_bulk_header_from<R: AsyncRead + Unpin>(
    recv: &mut R,
) -> Result<BulkHeader, TransportError> {
    let mut len_bytes = [0u8; 4];
    recv.read_exact(&mut len_bytes).await.map_err(stream_err)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > MAX_CONTROL_FRAME {
        return Err(TransportError::Frame(FrameError::TooLarge));
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await.map_err(stream_err)?;
    protocol::decode_bulk_header_payload(&payload).map_err(TransportError::Frame)
}

/// Copy chunk frames into `dest`, using a fixed-size buffer and verifying clean
/// EOF on `recv` once `size` bytes have been read.
pub async fn copy_bulk_body_async(
    recv: &mut RecvStream,
    size: u64,
    dest: &mut (impl AsyncWrite + Unpin),
) -> Result<(), TransportError> {
    copy_bulk_body_async_from(recv, size, dest).await
}

async fn copy_bulk_body_async_from<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    recv: &mut R,
    size: u64,
    dest: &mut W,
) -> Result<(), TransportError> {
    let mut got = 0u64;
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    while got < size {
        let mut chunk_len_bytes = [0u8; 4];
        recv.read_exact(&mut chunk_len_bytes)
            .await
            .map_err(stream_err)?;
        let n = protocol::chunk_len(u32::from_be_bytes(chunk_len_bytes))
            .map_err(TransportError::Frame)?;
        let end = got
            .checked_add(n as u64)
            .ok_or(TransportError::Frame(FrameError::BulkTooLarge))?;
        if end > size {
            return Err(TransportError::Frame(FrameError::BodySize {
                got: end,
                want: size,
            }));
        }
        let mut rem = n;
        while rem > 0 {
            let take = rem.min(buf.len());
            recv.read_exact(&mut buf[..take])
                .await
                .map_err(stream_err)?;
            dest.write_all(&buf[..take])
                .await
                .map_err(|err| TransportError::Stream(err.to_string()))?;
            rem -= take;
        }
        got = end;
    }
    expect_clean_eof_from(recv).await
}

/// Async reader over the logical payload of a chunked bulk stream (stripping
/// per-transport-frame 4-byte lengths and enforcing `header.size` + clean EOF).
struct BulkLogicalReader<'a, R> {
    recv: &'a mut R,
    total_size: u64,
    total_read: u64,
    frame_rem: usize,
}

impl<'a, R: AsyncRead + Unpin> BulkLogicalReader<'a, R> {
    fn new(recv: &'a mut R, total_size: u64) -> Self {
        Self {
            recv,
            total_size,
            total_read: 0,
            frame_rem: 0,
        }
    }

    fn remaining(&self) -> u64 {
        self.total_size.saturating_sub(self.total_read)
    }

    async fn read_exact_logical(&mut self, mut dst: &mut [u8]) -> Result<(), TransportError> {
        while !dst.is_empty() {
            if self.frame_rem == 0 {
                if self.total_read >= self.total_size {
                    return Err(TransportError::Frame(FrameError::Truncated));
                }
                let mut len_bytes = [0u8; 4];
                self.recv
                    .read_exact(&mut len_bytes)
                    .await
                    .map_err(stream_err)?;
                let n = protocol::chunk_len(u32::from_be_bytes(len_bytes))
                    .map_err(TransportError::Frame)?;
                let end = self
                    .total_read
                    .checked_add(n as u64)
                    .ok_or(TransportError::Frame(FrameError::BulkTooLarge))?;
                if end > self.total_size {
                    return Err(TransportError::Frame(FrameError::BodySize {
                        got: end,
                        want: self.total_size,
                    }));
                }
                self.frame_rem = n;
            }
            let take = dst.len().min(self.frame_rem);
            self.recv
                .read_exact(&mut dst[..take])
                .await
                .map_err(stream_err)?;
            self.frame_rem -= take;
            self.total_read += take as u64;
            dst = &mut dst[take..];
        }
        Ok(())
    }

    async fn finish(self) -> Result<(), TransportError> {
        if self.total_read != self.total_size || self.frame_rem != 0 {
            return Err(TransportError::Frame(FrameError::BodySize {
                got: self.total_read,
                want: self.total_size,
            }));
        }
        expect_clean_eof_from(self.recv).await
    }
}

async fn expect_clean_eof_from<R: AsyncRead + Unpin>(recv: &mut R) -> Result<(), TransportError> {
    let mut trailing = [0u8; 1];
    match recv.read(&mut trailing).await.map_err(stream_err)? {
        0 => Ok(()),
        _ => Err(TransportError::Frame(FrameError::TrailingBytes)),
    }
}

pub async fn receive_bulk_outcome(
    recv: &mut RecvStream,
    size: u64,
    job: ReceiveBulkJob,
) -> Result<ReceiveBulkOutcome, TransportError> {
    receive_bulk_outcome_from(recv, size, job).await
}

async fn receive_bulk_outcome_from<R: AsyncRead + Unpin>(
    recv: &mut R,
    size: u64,
    job: ReceiveBulkJob,
) -> Result<ReceiveBulkOutcome, TransportError> {
    let (content_hash, part_size) = (job.part.content_hash(), job.part.size());
    let session_gen = job.session_gen;
    let mut part = Some(job.part);
    let mut no_space = false;
    let mut reader = BulkLogicalReader::new(recv, size);
    let mut hdr_buf = [0u8; CHUNK_RECORD_HEADER_LEN];

    while reader.remaining() > 0 {
        if reader.remaining() < CHUNK_RECORD_HEADER_LEN as u64 {
            return Err(TransportError::Frame(FrameError::Truncated));
        }
        reader.read_exact_logical(&mut hdr_buf).await?;
        let chunk_hash = ChunkHash::from_bytes(hdr_buf[..32].try_into().expect("32 bytes"));
        let chunk_len = u32::from_be_bytes(hdr_buf[32..36].try_into().expect("4 bytes")) as usize;
        if chunk_len > protocol::MAX_BULK_CHUNK || (chunk_len as u64) > reader.remaining() {
            return Err(TransportError::Frame(FrameError::BulkTooLarge));
        }
        let mut chunk_bytes = vec![0u8; chunk_len];
        reader.read_exact_logical(&mut chunk_bytes).await?;
        if let Some(mut p) = part.take() {
            let (p, ok) = tokio::task::spawn_blocking(move || {
                let res = p.write_chunk(chunk_hash, &chunk_bytes);
                (p, res)
            })
            .await
            .map_err(|err| TransportError::Stream(format!("part write join: {err}")))?;
            match ok {
                Ok(true) => part = Some(p),
                Ok(false) => {}
                Err(e) if crate::disk::is_out_of_space(&e) => no_space = true,
                Err(e) => return Err(TransportError::Stream(e.to_string())),
            }
        }
    }
    reader.finish().await?;
    if no_space {
        return Ok(ReceiveBulkOutcome::NoSpace { content_hash, needed: part_size });
    }
    let Some(p) = part else {
        return Ok(ReceiveBulkOutcome::Failed { content_hash });
    };
    tokio::task::spawn_blocking(move || {
        ReceiveBulkJob {
            part: p,
            session_gen,
        }
        .finish()
    })
    .await
    .map_err(|err| TransportError::Stream(format!("part finalize join: {err}")))?
    .map_err(|err| TransportError::Stream(err.to_string()))
}

#[cfg(any(test, feature = "test-support"))]
pub async fn write_bulk(conn: &Connection, xfer: &BulkTransfer) -> Result<(), TransportError> {
    let mut send = conn.open_uni().await?;
    write_bulk_bytes(&mut send, &xfer.header, &xfer.body, protocol::MAX_BULK_CHUNK).await?;
    send.flush().await.map_err(stream_err)?;
    send.finish()
}

#[cfg(any(test, feature = "test-support"))]
pub async fn accept_bulk(conn: &Connection) -> Result<(BulkHeader, Vec<u8>), TransportError> {
    let mut recv = conn.accept_uni().await?;
    read_bulk(&mut recv).await
}

#[cfg(any(test, feature = "test-support"))]
pub async fn read_bulk(recv: &mut RecvStream) -> Result<(BulkHeader, Vec<u8>), TransportError> {
    let header = read_bulk_header(recv).await?;
    let mut body = Vec::new();
    copy_bulk_body_async(recv, header.size, &mut body).await?;
    Ok((header, body))
}

fn control_summary(msg: &ProtocolMessage) -> String {
    match msg {
        ProtocolMessage::ChangesResponse {
            checkout_id,
            entries,
            next_seq,
            next_after_path,
            master_seq,
            truncated,
        } => format!(
            "ChangesResponse checkout={checkout_id} entries={} next_seq={next_seq} next_after_path={next_after_path:?} master_seq={master_seq} truncated={truncated}",
            entries.len()
        ),
        ProtocolMessage::Commit { ops, .. } => {
            let path = ops.first().map_or("-", |op| op.path.as_str());
            format!("Commit ops={} path={path}", ops.len())
        }
        other => format!("{other:?}"),
    }
}

struct ControlBuffer {
    pending: Vec<u8>,
    pos: usize,
}

impl ControlBuffer {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            pos: 0,
        }
    }

    fn available(&self) -> usize {
        self.pending.len() - self.pos
    }

    fn shift_to_front(&mut self) {
        let rem = self.available();
        if rem == 0 {
            self.pending.clear();
        } else {
            self.pending.copy_within(self.pos.., 0);
            self.pending.truncate(rem);
        }
        self.pos = 0;
    }

    fn compact_if_needed(&mut self) {
        if self.pos == self.pending.len() {
            self.pending.clear();
            self.pos = 0;
            if self.pending.capacity() > CONTROL_SHRINK_CAP {
                self.pending.shrink_to(CONTROL_SHRINK_CAP);
            }
        } else if self.pos >= CONTROL_SHRINK_CAP && self.pos * 2 >= self.pending.len() {
            self.shift_to_front();
        }
    }

    async fn read_prefixed_with<R: AsyncRead + Unpin, T>(
        &mut self,
        stream: &mut R,
        decode: impl FnOnce(&[u8]) -> Result<T, FrameError>,
    ) -> Result<T, TransportError> {
        self.fill(stream, 4).await?;
        let header: [u8; 4] = self.pending[self.pos..self.pos + 4]
            .try_into()
            .expect("4 bytes");
        let len = u32::from_be_bytes(header) as usize;
        if len > MAX_CONTROL_FRAME {
            log::warn!(
                "incoming control length {len} exceeds 2 MiB (header {:02x} {:02x} {:02x} {:02x})",
                header[0],
                header[1],
                header[2],
                header[3]
            );
            return Err(TransportError::Frame(FrameError::TooLarge));
        }
        let total = 4 + len;
        self.fill(stream, total).await?;
        let res = decode(&self.pending[self.pos..self.pos + total]).map_err(TransportError::Frame);
        self.pos += total;
        self.compact_if_needed();
        res
    }

    #[cfg(test)]
    async fn read_prefixed<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
    ) -> Result<Vec<u8>, TransportError> {
        self.read_prefixed_with(stream, |frame| Ok(frame.to_vec()))
            .await
    }

    async fn fill<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
        need: usize,
    ) -> Result<(), TransportError> {
        if self.available() >= need {
            return Ok(());
        }
        if self.pos > 0 {
            self.shift_to_front();
        }
        if need > self.pending.capacity() {
            self.pending.reserve(need - self.pending.len());
        }
        while self.available() < need {
            let mut buf = [0u8; CONTROL_READ_CHUNK];
            match stream.read(&mut buf).await.map_err(stream_err)? {
                0 => return Err(TransportError::Closed),
                n => self.pending.extend_from_slice(&buf[..n]),
            }
        }
        Ok(())
    }
}

pub struct ControlReader {
    stream: RecvStream,
    buf: ControlBuffer,
}

impl ControlReader {
    fn new(stream: RecvStream) -> Self {
        Self {
            stream,
            buf: ControlBuffer::new(),
        }
    }

    async fn read_control(&mut self) -> Result<ProtocolMessage, TransportError> {
        self.buf
            .read_prefixed_with(&mut self.stream, |frame| {
                protocol::decode_control(frame).map(|(msg, _)| msg)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CONTROL_SHRINK_CAP, ControlBuffer, TransportError, copy_bulk_body_async_from,
        read_bulk_header_from, receive_bulk_outcome_from, write_bulk_stream_into,
    };
    use crate::cdc::{FastCdc, PartBuilder};
    use crate::meta::hash_bytes;
    use crate::protocol::{
        BulkHeader, FrameError, ProtocolMessage, decode_control, encode_control,
    };
    use crate::transfer::{
        BulkSource, FulfillJob, PreparedFulfill, ReceiveBulkJob, ReceiveBulkOutcome,
    };

    #[tokio::test]
    async fn bulk_reader_rejects_trailing_bytes_in_header_and_after_body() {
        let header = BulkHeader {
            content_hash: hash_bytes(b"hello"),
            chunk_count: 1,
            size: 5,
        };

        // Trailing byte inside the bulk header length prefix.
        let mut bad_payload =
            bincode::serde::encode_to_vec(&header, bincode::config::standard()).unwrap();
        bad_payload.push(0x99);
        let mut bad_hdr = (bad_payload.len() as u32).to_be_bytes().to_vec();
        bad_hdr.extend_from_slice(&bad_payload);
        let mut cursor = std::io::Cursor::new(bad_hdr);
        assert!(matches!(
            read_bulk_header_from(&mut cursor).await,
            Err(TransportError::Frame(FrameError::TrailingBytes))
        ));

        // Clean body with exact EOF succeeds; trailing byte after body fails.
        let mut good_body = 5u32.to_be_bytes().to_vec();
        good_body.extend_from_slice(b"hello");
        let mut out = Vec::new();
        copy_bulk_body_async_from(&mut std::io::Cursor::new(good_body.clone()), 5, &mut out)
            .await
            .unwrap();
        assert_eq!(out, b"hello");

        let mut trailing_body = good_body;
        trailing_body.push(0xFF);
        let mut out2 = Vec::new();
        assert!(matches!(
            copy_bulk_body_async_from(&mut std::io::Cursor::new(trailing_body), 5, &mut out2)
                .await,
            Err(TransportError::Frame(FrameError::TrailingBytes))
        ));
    }

    #[tokio::test]
    async fn streaming_chunks_send_and_receive_roundtrip_without_sockets() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let body: Vec<u8> = (0..(600 * 1024)).map(|i| ((i * 31) % 251) as u8).collect();
        let cdc = FastCdc::default();
        let manifest = cdc.chunk_bytes(&body);
        assert!(manifest.chunks.len() > 2);
        let file_path = crate::path::HostPath::resolve(
            src_dir.path(),
            &crate::path::CanonicalPath::parse("/big.bin").unwrap(),
        )
        .unwrap();
        std::fs::write(&file_path, &body).unwrap();

        let missing: Vec<_> = manifest.chunks.iter().map(|c| c.hash).collect();
        let job = FulfillJob {
            content_hash: manifest.content_hash,
            missing,
            sources: vec![file_path],
        };
        let prepared = match job.prepare_stream().unwrap() {
            PreparedFulfill::Bulk(p) => p,
            PreparedFulfill::Control(other) => panic!("expected Bulk, got {other:?}"),
        };
        assert!(matches!(prepared.body, BulkSource::FileChunks { .. }));

        let mut wire = Vec::new();
        write_bulk_stream_into(&mut wire, prepared).await.unwrap();
        let mut cursor = std::io::Cursor::new(wire);
        let hdr = read_bulk_header_from(&mut cursor).await.unwrap();
        let part = PartBuilder::create(dst_dir.path(), &manifest).unwrap().unwrap();
        let recv_job = ReceiveBulkJob {
            part: Box::new(part),
            session_gen: None,
        };
        match receive_bulk_outcome_from(&mut cursor, hdr.size, recv_job)
            .await
            .unwrap()
        {
            ReceiveBulkOutcome::Ready { part, .. } => {
                assert_eq!(part.content_hash(), manifest.content_hash);
                let part_path = part.path().to_path_buf();
                assert_eq!(std::fs::read(&part_path).unwrap(), body);
                drop(part);
                assert!(!part_path.exists());
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn control_buffer_reads_multiple_frames_with_cursor_and_shrinks_after_large_frame() {
        // 1. Multiple small frames coalesced in a single buffer advance `pos` without shifting.
        let mut stream_bytes = Vec::new();
        let msgs: Vec<ProtocolMessage> = (0..12)
            .map(|i| ProtocolMessage::Disconnect {
                reason: format!("msg-{i}"),
            })
            .collect();
        for msg in &msgs {
            stream_bytes.extend_from_slice(&encode_control(msg).unwrap());
        }
        let mut reader = ControlBuffer::new();
        let mut cursor = std::io::Cursor::new(stream_bytes);
        for (i, expected) in msgs.iter().enumerate() {
            let raw = reader.read_prefixed(&mut cursor).await.unwrap();
            assert_eq!(decode_control(&raw).unwrap().0, *expected);
            if i + 1 < msgs.len() {
                assert!(
                    reader.pos > 0,
                    "cursor should advance without draining on frame {i}"
                );
            }
        }
        assert_eq!(reader.pos, 0, "consumed buffer must reset cursor");
        assert!(reader.pending.is_empty());

        // 2. Large frame expands buffer, then shrinks back to CONTROL_SHRINK_CAP once consumed.
        let big = ProtocolMessage::Disconnect {
            reason: "L".repeat(256 * 1024),
        };
        let small = ProtocolMessage::Disconnect {
            reason: "after-big".into(),
        };
        let mut wire = encode_control(&big).unwrap();
        wire.extend_from_slice(&encode_control(&small).unwrap());
        let mut cursor = std::io::Cursor::new(wire);

        let got_big = reader
            .read_prefixed_with(&mut cursor, |buf| decode_control(buf).map(|(m, _)| m))
            .await
            .unwrap();
        assert_eq!(got_big, big);
        let got_small = reader
            .read_prefixed_with(&mut cursor, |buf| decode_control(buf).map(|(m, _)| m))
            .await
            .unwrap();
        assert_eq!(got_small, small);
        assert_eq!(reader.pos, 0);
        assert!(reader.pending.is_empty());
        assert!(
            reader.pending.capacity() <= CONTROL_SHRINK_CAP,
            "capacity {} should shrink to <= {}",
            reader.pending.capacity(),
            CONTROL_SHRINK_CAP
        );
    }
}
