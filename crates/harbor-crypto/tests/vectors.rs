//! Published known-answer vectors. They pin the wire behaviour of the identity
//! keys, so a dependency upgrade cannot silently change signatures or public keys.

use data_encoding::HEXLOWER;
use harbor_crypto::{identity, Identity};

fn hex(s: &str) -> Vec<u8> {
    HEXLOWER.decode(s.as_bytes()).expect("hex")
}

/// Ed25519 seed from RFC 8032 section 7.1 (TEST 1), X25519 scalar from RFC 7748 section 6.1 (Alice).
fn vector_identity() -> Identity {
    let mut secret = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    secret.extend(hex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    Identity::from_secret_bytes(&secret).expect("identity")
}

#[test]
fn ed25519_rfc8032_test_1() {
    let id = vector_identity();
    assert_eq!(
        id.public().signing.as_bytes().as_slice(),
        hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    );
    let expected = hex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert_eq!(id.sign(b"").as_slice(), expected);
    identity::verify(&id.public().signing, b"", &expected).expect("verify");
}

#[test]
fn x25519_rfc7748_public_key() {
    assert_eq!(
        vector_identity().public().agreement.as_bytes().as_slice(),
        hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
}
