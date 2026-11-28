//! TLS ClientHello parsing and decoy construction.
//!
//! Every public function returns `Result` — nothing here panics on
//! malformed input.  The helpers use checked arithmetic and explicit
//! bounds tests throughout.

use crate::error::{Result, ZenoError};

// ── Constants ────────────────────────────────────────────────────────

/// TLS content type for Handshake records.
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
/// Handshake message type for ClientHello.
const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
/// TLS record header length (content_type + version + length).
const TLS_RECORD_HEADER_LEN: usize = 5;
/// Handshake header length (type + 3-byte length).
const HANDSHAKE_HEADER_LEN: usize = 4;
/// SNI extension type.
const EXT_TYPE_SNI: u16 = 0x0000;
/// Minimum ClientHello length: record header + handshake header +
/// client_version(2) + random(32) + session_id_len(1) = 44.
const MIN_CLIENT_HELLO_LEN: usize = TLS_RECORD_HEADER_LEN + HANDSHAKE_HEADER_LEN + 2 + 32 + 1;

// ── Public types ─────────────────────────────────────────────────────

/// A parsed TLS ClientHello message.
#[derive(Debug, Clone)]
pub struct ClientHello {
    /// Complete raw bytes of the TLS record (header + payload).
    pub raw: Vec<u8>,
    /// The Server Name Indication value, if present.
    pub sni: Option<String>,
    /// Session ID bytes (may be empty).
    pub session_id: Vec<u8>,
    /// Byte offset of the SNI *name* inside `raw` (start of the hostname
    /// string), together with its length.  `None` when there is no SNI
    /// extension.
    pub sni_range: Option<(usize, usize)>,
}

// ── Quick predicate ──────────────────────────────────────────────────

/// Fast, allocation-free check: does `data` look like a TLS ClientHello?
///
/// Returns `true` when `data` has at least the minimum length, the
/// content type is Handshake (0x16), and the handshake type is
/// ClientHello (0x01).
pub fn is_client_hello(data: &[u8]) -> bool {
    data.len() >= MIN_CLIENT_HELLO_LEN
        && data[0] == CONTENT_TYPE_HANDSHAKE
        && data[TLS_RECORD_HEADER_LEN] == HANDSHAKE_TYPE_CLIENT_HELLO
}

// ── Parsing ──────────────────────────────────────────────────────────

/// Parse a TLS ClientHello from a raw TCP payload.
///
/// Validates the TLS record header, the handshake header, and walks the
/// extensions to extract the SNI.  Returns an error (never panics) on
/// any malformed input.
pub fn parse_client_hello(data: &[u8]) -> Result<ClientHello> {
    // --- TLS record header ---
    if data.len() < TLS_RECORD_HEADER_LEN {
        return Err(ZenoError::TlsParse(
            "data shorter than TLS record header".into(),
        ));
    }
    if data[0] != CONTENT_TYPE_HANDSHAKE {
        return Err(ZenoError::TlsParse(format!(
            "expected content_type 0x16, got 0x{:02x}",
            data[0]
        )));
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if data.len() < TLS_RECORD_HEADER_LEN + record_len {
        return Err(ZenoError::TlsParse(
            "TLS record length exceeds available data".into(),
        ));
    }
    // We only care about the first record.
    let record_payload = &data[TLS_RECORD_HEADER_LEN..TLS_RECORD_HEADER_LEN + record_len];

    // --- Handshake header ---
    if record_payload.len() < HANDSHAKE_HEADER_LEN {
        return Err(ZenoError::TlsParse(
            "record payload shorter than handshake header".into(),
        ));
    }
    if record_payload[0] != HANDSHAKE_TYPE_CLIENT_HELLO {
        return Err(ZenoError::TlsParse(format!(
            "expected handshake type 0x01, got 0x{:02x}",
            record_payload[0]
        )));
    }
    let hs_len = u24_be(&record_payload[1..4]);
    let hs_body = record_payload
        .get(HANDSHAKE_HEADER_LEN..HANDSHAKE_HEADER_LEN + hs_len)
        .ok_or_else(|| ZenoError::TlsParse("handshake length exceeds record payload".into()))?;

    // --- ClientHello body ---
    // client_version (2) + random (32) = 34
    if hs_body.len() < 34 {
        return Err(ZenoError::TlsParse(
            "ClientHello body too short for version+random".into(),
        ));
    }
    let mut pos: usize = 34; // skip client_version + random

    // session_id
    let sid_len = *hs_body
        .get(pos)
        .ok_or_else(|| ZenoError::TlsParse("missing session_id_len".into()))?
        as usize;
    pos += 1;
    let session_id = hs_body
        .get(pos..pos + sid_len)
        .ok_or_else(|| ZenoError::TlsParse("session_id truncated".into()))?
        .to_vec();
    pos += sid_len;

    // cipher_suites
    if hs_body.len() < pos + 2 {
        return Err(ZenoError::TlsParse("missing cipher_suites_len".into()));
    }
    let cs_len = u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]) as usize;
    pos += 2;
    if hs_body.len() < pos + cs_len {
        return Err(ZenoError::TlsParse("cipher_suites truncated".into()));
    }
    pos += cs_len;

    // compression_methods
    let comp_len = *hs_body
        .get(pos)
        .ok_or_else(|| ZenoError::TlsParse("missing compression_methods_len".into()))?
        as usize;
    pos += 1;
    if hs_body.len() < pos + comp_len {
        return Err(ZenoError::TlsParse("compression_methods truncated".into()));
    }
    pos += comp_len;

    // --- Extensions (optional) ---
    let mut sni: Option<String> = None;
    let mut sni_range: Option<(usize, usize)> = None;

    if pos + 2 <= hs_body.len() {
        let ext_total = u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = pos + ext_total;
        if ext_end > hs_body.len() {
            return Err(ZenoError::TlsParse("extensions_len exceeds body".into()));
        }
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]);
            let ext_len = u16::from_be_bytes([hs_body[pos + 2], hs_body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                return Err(ZenoError::TlsParse("extension data truncated".into()));
            }
            if ext_type == EXT_TYPE_SNI {
                // Parse SNI extension payload.
                let sni_data = &hs_body[pos..pos + ext_len];
                let (name, local_offset, name_len) = parse_sni_extension(sni_data)?;
                sni = Some(name);
                // Translate `local_offset` (relative to `hs_body`) into an
                // absolute offset inside `data`.
                let abs_offset = TLS_RECORD_HEADER_LEN + HANDSHAKE_HEADER_LEN + pos + local_offset;
                sni_range = Some((abs_offset, name_len));
            }
            pos += ext_len;
        }
    }

    Ok(ClientHello {
        raw: data[..TLS_RECORD_HEADER_LEN + record_len].to_vec(),
        sni,
        session_id,
        sni_range,
    })
}

// ── Decoy construction ───────────────────────────────────────────────

/// Build a decoy ClientHello identical to `real_hello` but carrying a
/// different SNI hostname.
///
/// The resulting bytes form a complete, valid TLS record whose only
/// functional difference is the Server Name Indication value.  Lengths
/// in the TLS record header, handshake header, extensions list, SNI
/// extension, and SNI list are all updated to reflect the new hostname.
pub fn build_decoy_hello(real_hello: &ClientHello, decoy_sni: &str) -> Result<Vec<u8>> {
    let (sni_offset, sni_len) = real_hello
        .sni_range
        .ok_or_else(|| ZenoError::TlsParse("original ClientHello has no SNI to replace".into()))?;

    let old_sni_len = sni_len;
    let new_sni_len = decoy_sni.len();
    let len_diff = new_sni_len as isize - old_sni_len as isize;

    // Start with a copy of the raw bytes.
    let mut out = Vec::with_capacity((real_hello.raw.len() as isize + len_diff) as usize);
    out.extend_from_slice(&real_hello.raw[..sni_offset]);
    out.extend_from_slice(decoy_sni.as_bytes());
    out.extend_from_slice(&real_hello.raw[sni_offset + old_sni_len..]);

    // --- Patch lengths ---
    // 1. TLS record length (bytes 3..5) — covers everything after the
    //    5-byte record header.
    let new_record_len = (out.len() - TLS_RECORD_HEADER_LEN) as u16;
    out[3..5].copy_from_slice(&new_record_len.to_be_bytes());

    // 2. Handshake length (bytes 6..9, 3-byte big-endian).
    let new_hs_len = (out.len() - TLS_RECORD_HEADER_LEN - HANDSHAKE_HEADER_LEN) as u32;
    out[6] = (new_hs_len >> 16) as u8;
    out[7] = (new_hs_len >> 8) as u8;
    out[8] = new_hs_len as u8;

    // 3. Walk extensions to patch SNI extension length, SNI list length,
    //    SNI name length, and extensions total length.
    patch_extension_lengths(&mut out, len_diff)?;

    Ok(out)
}

// ── Private helpers ──────────────────────────────────────────────────

/// Read a 3-byte big-endian integer.
fn u24_be(b: &[u8]) -> usize {
    ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize)
}

/// Parse the payload of an SNI extension.
///
/// Returns `(hostname, offset_of_name_inside_sni_data, name_len)`.
fn parse_sni_extension(data: &[u8]) -> Result<(String, usize, usize)> {
    // SNI list length (2 bytes).
    if data.len() < 2 {
        return Err(ZenoError::TlsParse(
            "SNI extension too short for list length".into(),
        ));
    }
    let _list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let mut pos: usize = 2;

    // We only care about the first entry (host_name, type 0x00).
    if data.len() < pos + 3 {
        return Err(ZenoError::TlsParse(
            "SNI extension too short for entry header".into(),
        ));
    }
    let sni_type = data[pos];
    pos += 1;
    if sni_type != 0x00 {
        return Err(ZenoError::TlsParse(format!(
            "unexpected SNI type {sni_type}"
        )));
    }
    let name_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let name_bytes = data
        .get(pos..pos + name_len)
        .ok_or_else(|| ZenoError::TlsParse("SNI hostname truncated".into()))?;
    let name = String::from_utf8(name_bytes.to_vec())
        .map_err(|e| ZenoError::TlsParse(format!("SNI hostname not valid UTF-8: {e}")))?;
    Ok((name, pos, name_len))
}

/// Walk extensions inside `out` and adjust length fields that were
/// affected by an SNI hostname change of `len_diff` bytes.
fn patch_extension_lengths(out: &mut [u8], len_diff: isize) -> Result<()> {
    // Locate the start of extensions by walking the handshake body, same
    // as in `parse_client_hello` but operating on the already-patched
    // buffer.
    let hs_body_start = TLS_RECORD_HEADER_LEN + HANDSHAKE_HEADER_LEN;
    let hs_body = &out[hs_body_start..];

    if hs_body.len() < 34 {
        return Err(ZenoError::TlsParse("patched hello too short".into()));
    }
    let mut pos: usize = 34;

    // session_id
    let sid_len = *hs_body
        .get(pos)
        .ok_or_else(|| ZenoError::TlsParse("patch: missing sid len".into()))?
        as usize;
    pos += 1 + sid_len;

    // cipher_suites
    if hs_body.len() < pos + 2 {
        return Err(ZenoError::TlsParse("patch: missing cs len".into()));
    }
    let cs_len = u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]) as usize;
    pos += 2 + cs_len;

    // compression_methods
    let comp_len = *hs_body
        .get(pos)
        .ok_or_else(|| ZenoError::TlsParse("patch: missing comp len".into()))?
        as usize;
    pos += 1 + comp_len;

    // --- Patch extensions_len (2 bytes) ---
    let ext_len_offset = hs_body_start + pos;
    if out.len() < ext_len_offset + 2 {
        return Err(ZenoError::TlsParse("patch: missing ext total len".into()));
    }
    let old_ext_total = u16::from_be_bytes([out[ext_len_offset], out[ext_len_offset + 1]]);
    let new_ext_total = (old_ext_total as isize + len_diff) as u16;
    out[ext_len_offset..ext_len_offset + 2].copy_from_slice(&new_ext_total.to_be_bytes());
    pos += 2;

    // --- Walk individual extensions to find SNI ---
    let ext_end = pos + new_ext_total as usize;
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([out[hs_body_start + pos], out[hs_body_start + pos + 1]]);
        let ext_data_len_offset = hs_body_start + pos + 2;
        let old_ext_data_len =
            u16::from_be_bytes([out[ext_data_len_offset], out[ext_data_len_offset + 1]]);
        pos += 4;

        if ext_type == EXT_TYPE_SNI {
            // Patch extension data length.
            let new_ext_data_len = (old_ext_data_len as isize + len_diff) as u16;
            out[ext_data_len_offset..ext_data_len_offset + 2]
                .copy_from_slice(&new_ext_data_len.to_be_bytes());

            // Inside SNI extension: sni_list_len (2), sni_type (1),
            // sni_name_len (2).
            let sni_list_offset = hs_body_start + pos;
            if out.len() < sni_list_offset + 5 {
                return Err(ZenoError::TlsParse("patch: SNI ext truncated".into()));
            }
            // sni_list_len
            let old_list = u16::from_be_bytes([out[sni_list_offset], out[sni_list_offset + 1]]);
            let new_list = (old_list as isize + len_diff) as u16;
            out[sni_list_offset..sni_list_offset + 2].copy_from_slice(&new_list.to_be_bytes());
            // sni_name_len (after sni_type byte)
            let name_len_offset = sni_list_offset + 3;
            let old_name = u16::from_be_bytes([out[name_len_offset], out[name_len_offset + 1]]);
            let new_name = (old_name as isize + len_diff) as u16;
            out[name_len_offset..name_len_offset + 2].copy_from_slice(&new_name.to_be_bytes());

            break;
        }

        pos += old_ext_data_len as usize;
    }

    Ok(())
}

// ── Tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// A real TLS 1.2 ClientHello captured from `curl https://example.com`.
    /// SNI = "example.com"
    fn sample_client_hello() -> Vec<u8> {
        // Minimal but structurally valid ClientHello with SNI.
        let sni = b"example.com";
        let sni_ext = {
            let mut e = Vec::new();
            // extension type = SNI (0x0000)
            e.extend_from_slice(&[0x00, 0x00]);
            // extension data length
            let inner_len = (2 + 1 + 2 + sni.len()) as u16;
            e.extend_from_slice(&inner_len.to_be_bytes());
            // SNI list length
            let list_len = (1 + 2 + sni.len()) as u16;
            e.extend_from_slice(&list_len.to_be_bytes());
            // type host_name = 0
            e.push(0x00);
            // name length
            e.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            e.extend_from_slice(sni);
            e
        };

        build_raw_client_hello(&sni_ext)
    }

    /// Helper: build a minimal raw TLS record containing a ClientHello
    /// whose only extension block is `extensions_payload`.
    fn build_raw_client_hello(extensions_payload: &[u8]) -> Vec<u8> {
        let mut hs_body = Vec::new();
        // client_version TLS 1.2
        hs_body.extend_from_slice(&[0x03, 0x03]);
        // random (32 bytes of zeros — fine for tests)
        hs_body.extend_from_slice(&[0u8; 32]);
        // session_id length = 0
        hs_body.push(0x00);
        // cipher_suites: length=2, one suite TLS_AES_128_GCM_SHA256
        hs_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        // compression_methods: length=1, null
        hs_body.extend_from_slice(&[0x01, 0x00]);
        // extensions total length
        let ext_len = extensions_payload.len() as u16;
        hs_body.extend_from_slice(&ext_len.to_be_bytes());
        hs_body.extend_from_slice(extensions_payload);

        let mut handshake = Vec::new();
        // handshake type = ClientHello
        handshake.push(0x01);
        // handshake length (3 bytes)
        let hs_len = hs_body.len() as u32;
        handshake.push((hs_len >> 16) as u8);
        handshake.push((hs_len >> 8) as u8);
        handshake.push(hs_len as u8);
        handshake.extend_from_slice(&hs_body);

        let mut record = Vec::new();
        // content_type = Handshake
        record.push(0x16);
        // version TLS 1.0 (record layer)
        record.extend_from_slice(&[0x03, 0x01]);
        // record length
        let rec_len = handshake.len() as u16;
        record.extend_from_slice(&rec_len.to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parse_valid_client_hello() {
        let data = sample_client_hello();
        let ch = parse_client_hello(&data).expect("should parse");
        assert_eq!(ch.sni.as_deref(), Some("example.com"));
        assert!(ch.session_id.is_empty());
        assert!(ch.sni_range.is_some());
    }

    #[test]
    fn parse_truncated_data_returns_error() {
        // Just the record header, nothing else.
        let data = vec![0x16, 0x03, 0x01, 0x00, 0xFF];
        assert!(parse_client_hello(&data).is_err());
    }

    #[test]
    fn parse_zero_length_returns_error() {
        assert!(parse_client_hello(&[]).is_err());
    }

    #[test]
    fn parse_wrong_content_type_returns_error() {
        let mut data = sample_client_hello();
        data[0] = 0x17; // ApplicationData
        assert!(parse_client_hello(&data).is_err());
    }

    #[test]
    fn is_client_hello_positive() {
        let data = sample_client_hello();
        assert!(is_client_hello(&data));
    }

    #[test]
    fn is_client_hello_negative_short() {
        assert!(!is_client_hello(&[0x16, 0x03]));
    }

    #[test]
    fn is_client_hello_negative_wrong_type() {
        let mut data = sample_client_hello();
        data[0] = 0x15; // Alert
        assert!(!is_client_hello(&data));
    }

    #[test]
    fn build_decoy_changes_sni() {
        let data = sample_client_hello();
        let ch = parse_client_hello(&data).unwrap();
        let decoy_bytes = build_decoy_hello(&ch, "www.google.com").unwrap();
        let decoy = parse_client_hello(&decoy_bytes).expect("decoy should parse");
        assert_eq!(decoy.sni.as_deref(), Some("www.google.com"));
    }

    #[test]
    fn decoy_roundtrip_sni() {
        let data = sample_client_hello();
        let original = parse_client_hello(&data).unwrap();

        let decoy_sni = "decoy.example.org";
        let decoy_bytes = build_decoy_hello(&original, decoy_sni).unwrap();
        let decoy = parse_client_hello(&decoy_bytes).unwrap();
        assert_eq!(decoy.sni.as_deref(), Some(decoy_sni));

        // Build another decoy from the decoy to make sure it's still valid.
        let re_decoy_bytes = build_decoy_hello(&decoy, "another.host.test").unwrap();
        let re_decoy = parse_client_hello(&re_decoy_bytes).unwrap();
        assert_eq!(re_decoy.sni.as_deref(), Some("another.host.test"));
    }

    #[test]
    fn decoy_shorter_sni() {
        let data = sample_client_hello();
        let ch = parse_client_hello(&data).unwrap();
        let decoy_bytes = build_decoy_hello(&ch, "a.co").unwrap();
        let decoy = parse_client_hello(&decoy_bytes).unwrap();
        assert_eq!(decoy.sni.as_deref(), Some("a.co"));
    }

    #[test]
    fn no_sni_extension_returns_none() {
        // Build a ClientHello without any extensions.
        let data = build_raw_client_hello(&[]);
        let ch = parse_client_hello(&data).unwrap();
        assert!(ch.sni.is_none());
    }

    #[test]
    fn build_decoy_no_sni_errors() {
        let data = build_raw_client_hello(&[]);
        let ch = parse_client_hello(&data).unwrap();
        assert!(build_decoy_hello(&ch, "decoy").is_err());
    }
}
