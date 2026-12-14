//! Unit tests for streaming archive codecs and bounded decompression.

use std::io::Cursor;

use super::*;

#[test]
fn from_nar_compression_parses_known_values_and_rejects_unknown() {
    assert_eq!(Codec::from_nar_compression("none").unwrap(), Codec::None);
    assert_eq!(Codec::from_nar_compression("").unwrap(), Codec::None);
    assert_eq!(Codec::from_nar_compression("zstd").unwrap(), Codec::Zstd);
    assert_eq!(Codec::from_nar_compression("xz").unwrap(), Codec::Xz);

    let err = Codec::from_nar_compression("lz4").unwrap_err();
    assert!(matches!(
        err,
        ArchiveError::UnsupportedCodec { codec } if codec == "lz4"
    ));
}

#[test]
fn uncompressed_codec_enforces_exact_cap_and_hashes() {
    let payload = b"hello aos-archive";
    let decoded =
        decompress_to_vec(Cursor::new(payload), Codec::None, DecodeLimits::new(17)).unwrap();
    assert_eq!(decoded, payload);

    let mut sink = Vec::new();
    let err = decompress_to_writer(
        Cursor::new(payload),
        &mut sink,
        Codec::None,
        DecodeLimits::new(16),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ArchiveError::ExceedsOutputLimit { limit: 16 }
    ));
    assert_eq!(sink.len(), 16);

    let (digest, len) =
        hash_decompressed(Cursor::new(payload), Codec::None, DecodeLimits::new(17)).unwrap();
    assert_eq!(len, 17);
    assert_eq!(digest, Sha256Digest::of_bytes(payload));
}

#[test]
fn zero_byte_limit_accepts_empty_and_rejects_nonempty() {
    let decoded = decompress_to_vec(Cursor::new(b""), Codec::None, DecodeLimits::new(0)).unwrap();
    assert!(decoded.is_empty());

    let mut sink = Vec::new();
    let err = decompress_to_writer(
        Cursor::new(b"x"),
        &mut sink,
        Codec::None,
        DecodeLimits::new(0),
    )
    .unwrap_err();
    assert!(matches!(err, ArchiveError::ExceedsOutputLimit { limit: 0 }));
    assert!(sink.is_empty());
}

#[cfg(feature = "flate2")]
mod flate2_tests {
    use super::*;

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn zlib_bytes(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn gzip_round_trips_enforces_limit_and_rejects_trailing_bytes() {
        let payload = vec![b'A'; 64 * 1024];
        let compressed = gzip_bytes(&payload);
        assert!(compressed.len() < 1024, "fixture should compress sharply");

        let decoded = decompress_to_vec(
            compressed.as_slice(),
            Codec::Gzip,
            DecodeLimits::new(payload.len() as u64).reject_trailing(true),
        )
        .unwrap();
        assert_eq!(decoded, payload);

        // Bomb exceeding limit must fail without writing past the cap.
        let mut sink = Vec::new();
        let err = decompress_to_writer(
            compressed.as_slice(),
            &mut sink,
            Codec::Gzip,
            DecodeLimits::new(1024),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ArchiveError::ExceedsOutputLimit { limit: 1024 }
        ));
        assert_eq!(sink.len(), 1024);

        // Trailing bytes rejected when requested, accepted otherwise.
        let mut with_trailing = gzip_bytes(b"clean");
        with_trailing.extend_from_slice(b"trailing");
        assert_eq!(
            decompress_to_vec(
                with_trailing.as_slice(),
                Codec::Gzip,
                DecodeLimits::new(64).reject_trailing(false),
            )
            .unwrap(),
            b"clean"
        );
        let err = decompress_to_vec(
            with_trailing.as_slice(),
            Codec::Gzip,
            DecodeLimits::new(64).reject_trailing(true),
        )
        .unwrap_err();
        assert!(matches!(err, ArchiveError::TrailingData));
    }

    #[test]
    fn multi_gzip_decodes_concatenated_members_and_rejects_garbage_or_bombs() {
        let mut combined = gzip_bytes(b"member-one-");
        combined.extend_from_slice(&gzip_bytes(b"member-two"));
        let decoded = decompress_to_vec(
            combined.as_slice(),
            Codec::MultiGzip,
            DecodeLimits::new(64).reject_trailing(true),
        )
        .unwrap();
        assert_eq!(decoded, b"member-one-member-two");

        let (digest, size) = hash_decompressed(
            combined.as_slice(),
            Codec::MultiGzip,
            DecodeLimits::new(64).reject_trailing(true),
        )
        .unwrap();
        assert_eq!(size, 21);
        assert_eq!(digest, Sha256Digest::of_bytes(b"member-one-member-two"));

        let mut garbage = combined.clone();
        garbage.extend_from_slice(b"not-gzip");
        assert!(
            decompress_to_vec(
                garbage.as_slice(),
                Codec::MultiGzip,
                DecodeLimits::new(64).reject_trailing(true),
            )
            .is_err()
        );

        let bomb = gzip_bytes(&vec![0_u8; 128 * 1024]);
        let err = hash_decompressed(bomb.as_slice(), Codec::MultiGzip, DecodeLimits::new(4096))
            .unwrap_err();
        assert!(matches!(
            err,
            ArchiveError::ExceedsOutputLimit { limit: 4096 }
        ));
    }

    #[test]
    fn zlib_enforces_limit_and_trailing_byte_policy() {
        let payload = vec![b'Z'; 32 * 1024];
        let compressed = zlib_bytes(&payload);

        let decoded = decompress_to_vec(
            compressed.as_slice(),
            Codec::Zlib,
            DecodeLimits::new(payload.len() as u64).reject_trailing(true),
        )
        .unwrap();
        assert_eq!(decoded, payload);

        let err = decompress_to_vec(
            compressed.as_slice(),
            Codec::Zlib,
            DecodeLimits::new(payload.len() as u64 - 1),
        )
        .unwrap_err();
        assert!(matches!(err, ArchiveError::ExceedsOutputLimit { .. }));

        let mut with_trailing = zlib_bytes(b"ok");
        with_trailing.push(0xff);
        let err = decompress_to_vec(
            with_trailing.as_slice(),
            Codec::Zlib,
            DecodeLimits::new(16).reject_trailing(true),
        )
        .unwrap_err();
        assert!(matches!(err, ArchiveError::TrailingData));
    }
}

#[cfg(feature = "zstd")]
mod zstd_tests {
    use super::*;

    #[test]
    fn zstd_enforces_bomb_limit_and_hashes() {
        let payload = vec![b'B'; 256 * 1024];
        let compressed = zstd::stream::encode_all(payload.as_slice(), 3).unwrap();
        assert!(compressed.len() < 1024);

        let (digest, size) = hash_decompressed(
            compressed.as_slice(),
            Codec::Zstd,
            DecodeLimits::new(payload.len() as u64),
        )
        .unwrap();
        assert_eq!(size, payload.len() as u64);
        assert_eq!(digest, Sha256Digest::of_bytes(&payload));

        let mut sink = Vec::new();
        let err = decompress_to_writer(
            compressed.as_slice(),
            &mut sink,
            Codec::Zstd,
            DecodeLimits::new(2048),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ArchiveError::ExceedsOutputLimit { limit: 2048 }
        ));
        assert_eq!(sink.len(), 2048);
    }

    #[test]
    fn zstd_dictionary_round_trip_and_limit() {
        let dict = b"repeated-aos-registry-pack-dictionary-prefix-0123456789";
        let payload = b"repeated-aos-registry-pack-dictionary-prefix-payload";

        let mut encoder =
            zstd::stream::write::Encoder::with_dictionary(Vec::new(), 1, dict).unwrap();
        encoder.write_all(payload).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut out = Vec::new();
        let written = decompress_zstd_with_dictionary(
            compressed.as_slice(),
            Some(dict),
            &mut out,
            DecodeLimits::new(payload.len() as u64),
        )
        .unwrap();
        assert_eq!(written, payload.len() as u64);
        assert_eq!(out, payload);

        let mut small = Vec::new();
        let err = decompress_zstd_with_dictionary(
            compressed.as_slice(),
            Some(dict),
            &mut small,
            DecodeLimits::new(10),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ArchiveError::ExceedsOutputLimit { limit: 10 }
        ));
        assert_eq!(small.len(), 10);
    }

    #[test]
    fn bounded_decoder_enforces_limit_as_read_adapter() {
        let payload = vec![b'R'; 32 * 1024];
        let compressed = zstd::stream::encode_all(payload.as_slice(), 1).unwrap();

        let mut reader =
            open_decoder(compressed.as_slice(), Codec::Zstd, DecodeLimits::new(100)).unwrap();
        let mut out = Vec::new();
        let err = reader.read_to_end(&mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(out.len(), 100);
    }
}

#[cfg(feature = "xz")]
mod xz_tests {
    use super::*;

    fn xz_bytes(data: &[u8]) -> Vec<u8> {
        let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 1);
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn xz_decodes_concatenated_streams_and_blocks_output_and_memory_bombs() {
        let mut combined = xz_bytes(b"first-stream-");
        combined.extend_from_slice(&xz_bytes(b"second-stream"));

        let decoded =
            decompress_to_vec(combined.as_slice(), Codec::Xz, DecodeLimits::new(64)).unwrap();
        assert_eq!(decoded, b"first-stream-second-stream");

        let bomb = xz_bytes(&vec![b'X'; 128 * 1024]);
        let mut sink = Vec::new();
        let err = decompress_to_writer(
            bomb.as_slice(),
            &mut sink,
            Codec::Xz,
            DecodeLimits::new(1024),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ArchiveError::ExceedsOutputLimit { limit: 1024 }
        ));
        assert_eq!(sink.len(), 1024);

        // Impossibly tiny liblzma memory budget must reject the stream.
        let mem_err = decompress_to_vec(
            bomb.as_slice(),
            Codec::Xz,
            DecodeLimits::new(256 * 1024).with_max_memory(1024),
        )
        .unwrap_err();
        assert!(matches!(mem_err, ArchiveError::Io(_)));
    }

    #[test]
    fn xz_rejects_check_none_stream() {
        let stream = xz2::stream::Stream::new_easy_encoder(1, xz2::stream::Check::None).unwrap();
        let mut encoder = xz2::write::XzEncoder::new_stream(Vec::new(), stream);
        encoder.write_all(b"no-check-payload").unwrap();
        let compressed = encoder.finish().unwrap();

        let err =
            decompress_to_vec(compressed.as_slice(), Codec::Xz, DecodeLimits::new(64)).unwrap_err();
        assert!(matches!(err, ArchiveError::Io(_)));
    }

    #[test]
    fn xz_rejects_trailing_garbage() {
        let mut with_garbage = xz_bytes(b"valid");
        with_garbage.extend_from_slice(b"trailing-garbage");

        assert!(
            decompress_to_vec(
                with_garbage.as_slice(),
                Codec::Xz,
                DecodeLimits::new(64).reject_trailing(true),
            )
            .is_err()
        );
    }
}
