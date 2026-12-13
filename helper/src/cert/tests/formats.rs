use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};

// RFC 7292: v3, id-data, explicit OCTET STRING containing an empty AuthenticatedSafe.
pub(super) const EMPTY_PFX: &[u8] =
    b"\x30\x16\x02\x01\x03\x30\x11\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01\xa0\x04\x04\x02\x30\x00";

fn request(filename: &str, content: &[u8]) -> Request {
    Request {
        action: "import".into(),
        payload: json!({"filename": filename, "content_b64": STANDARD.encode(content)}),
    }
}

fn no_extraction(_: &[u8], _: &str) -> Result<Vec<u8>, Error> {
    panic!("non-PFX input reached the PKCS#12 extractor")
}

fn rejected(request: &Request) -> Reply {
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let dirs = ImportDirs {
        ca: &root.path().join("x509ca"),
        personal: &root.path().join("x509"),
        private: &root.path().join("private"),
    };
    let reply = import_into(request, &dirs, no_extraction).err().expect("invalid input");
    assert_eq!(reply.error, Some("invalid_arg"));
    assert!(fs::read_dir(root.path()).unwrap().next().is_none());
    reply
}

#[test]
fn complete_der_and_pem_import_by_content_even_with_pfx_names() {
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let dirs = ImportDirs {
        ca: &root.path().join("x509ca"),
        personal: &root.path().join("x509"),
        private: &root.path().join("private"),
    };
    let der = STANDARD.decode(first_block(CA_PEM, "CERTIFICATE").unwrap()).unwrap();
    let ca = import_into(&request("ca.p12", &der), &dirs, no_extraction).unwrap();
    let client = import_into(&request("client.pfx", CLIENT_PEM.as_bytes()), &dirs, no_extraction)
        .unwrap();
    assert_eq!(ca[0].cert.id, CA_ID);
    assert_eq!(client[0].cert.id, CLIENT_ID);
    assert_eq!(read_cert(&dirs.ca.join(CA_FILE)).unwrap().id, CA_ID);
    assert_eq!(read_cert(&dirs.personal.join(CLIENT_FILE)).unwrap().id, CLIENT_ID);
}

fn tlv(tag: u8, body: Vec<u8>) -> Vec<u8> {
    let length = u16::try_from(body.len()).unwrap();
    let mut encoded = vec![tag];
    match length {
        0..=127 => encoded.push(length as u8),
        128..=255 => encoded.extend([0x81, length as u8]),
        _ => {
            encoded.push(0x82);
            encoded.extend(length.to_be_bytes());
        }
    }
    encoded.extend(body);
    encoded
}

fn certificate_only_pfx() -> Vec<u8> {
    fn tagged(oid: &[u8], value: Vec<u8>) -> Vec<u8> {
        tlv(0x30, [oid.to_vec(), tlv(0xa0, value)].concat())
    }
    fn data(value: Vec<u8>) -> Vec<u8> {
        tagged(b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01", tlv(0x04, value))
    }
    let der = STANDARD.decode(first_block(CLIENT_PEM, "CERTIFICATE").unwrap()).unwrap();
    let cert = tagged(b"\x06\x0a\x2a\x86\x48\x86\xf7\x0d\x01\x09\x16\x01", tlv(0x04, der));
    let bag = tagged(b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01\x03", cert);
    let safe = tlv(0x30, data(tlv(0x30, bag)));
    tlv(0x30, [vec![2, 1, 3], data(safe)].concat())
}

#[test]
fn binary_and_armored_pfx_reach_extraction_as_a_complete_container() {
    let pfx = certificate_only_pfx();
    let armor = format!("-----BEGIN PKCS12-----\n{}\n-----END PKCS12-----", STANDARD.encode(&pfx));
    for bytes in [pfx.as_slice(), armor.as_bytes()] {
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let dirs = ImportDirs {
            ca: &root.path().join("x509ca"),
            personal: &root.path().join("x509"),
            private: &root.path().join("private"),
        };
        let imported = import_into(&request("client.der", bytes), &dirs, |input, _| {
            assert_eq!(input, pfx.as_slice());
            Ok(CLIENT_PEM.as_bytes().to_vec())
        })
        .unwrap();
        assert_eq!(imported[0].cert.id, CLIENT_ID);
    }
}

#[test]
fn partial_or_concatenated_binary_objects_are_not_imported() {
    for prefix in [&[0x30, 0x81][..], &[0x30, 0x82, 1], &[0x30, 0x83], &[0x30, 0]] {
        rejected(&request("invalid.pfx", prefix));
    }
    let der = STANDARD.decode(first_block(CLIENT_PEM, "CERTIFICATE").unwrap()).unwrap();
    for bytes in [der.as_slice(), EMPTY_PFX] {
        rejected(&request("short.der", &bytes[..bytes.len() - 1]));
        rejected(&request("trailing.der", &[bytes, &[0]].concat()));
        rejected(&request("two.der", &[bytes, bytes].concat()));
    }
    let mut wrong_oid = EMPTY_PFX.to_vec();
    wrong_oid[17] = 0x05;
    rejected(&request("other.p12", &wrong_oid));
}

#[test]
fn bad_later_pem_block_prevents_partial_import() {
    let der = STANDARD.decode(first_block(CLIENT_PEM, "CERTIFICATE").unwrap()).unwrap();
    for suffix in [
        "-----BEGIN CERTIFICATE-----\nAA==\n-----END PRIVATE KEY-----".to_owned(),
        "-----BEGIN CERTIFICATE-----\n***\n-----END CERTIFICATE-----".to_owned(),
        certificate_pem(&[der, vec![0]].concat()),
        certificate_pem(EMPTY_PFX),
    ] {
        rejected(&request("bundle.pem", format!("{CA_PEM}\n{suffix}").as_bytes()));
    }
}

fn pkcs8_envelope(version: u8, attributes: bool, public_key: bool) -> Vec<u8> {
    let algorithm =
        tlv(0x30, [b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01".to_vec(), tlv(0x05, vec![])].concat());
    let mut body: Vec<u8> = [tlv(0x02, vec![version]), algorithm, tlv(0x04, vec![0])].concat();
    if attributes {
        body.extend(tlv(0xa0, vec![0x30, 0x00]));
    }
    if public_key {
        body.extend(tlv(0x81, vec![0]));
    }
    tlv(0x30, body)
}

#[test]
fn pkcs8_envelope_version_matches_public_key_presence_in_the_parser() {
    for (version, attributes, public_key, accepted) in [
        (0, false, false, true),
        (1, false, true, true),
        (0, false, true, false),
        (1, false, false, false),
        (0, true, false, true),
        (1, true, true, true),
        (0, true, true, false),
        (1, true, false, false),
    ] {
        let envelope = pkcs8_envelope(version, attributes, public_key);
        assert_eq!(private_key_info(&envelope).is_some(), accepted, "version {version}, attributes {attributes}, public_key {public_key}");
    }
}

#[test]
fn invalid_key_inside_a_pkcs8_envelope_prevents_certificate_publication() {
    // The RSA algorithm identifier is valid; a single zero byte is not an RSA key.
    let invalid = b"\x30\x15\x02\x01\x00\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x04\x01\x00";
    let bundle = format!(
        "{CA_PEM}\n-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
        STANDARD.encode(invalid)
    );
    rejected(&request("bundle.pem", bundle.as_bytes()));
}

#[test]
fn encrypted_pem_is_explicitly_refused_even_after_a_certificate() {
    for block in [
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAA==\n-----END ENCRYPTED PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAA==\n-----END RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----\nDEK-Info: unsupported\n\nAA==\n-----END EC PRIVATE KEY-----",
    ] {
        let bundle = format!("0 preamble\n{CA_PEM}\n{block}").replace('\n', "\r");
        for text in [block, bundle.as_str()] {
            let mut input = request("encrypted.p12", text.as_bytes());
            input.payload["password"] = json!("");
            assert!(rejected(&input).detail.unwrap().contains("Зашифрованный PEM"));
        }
    }
}
