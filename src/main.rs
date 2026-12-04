//! RFC 9980 algorithm 30 (ML-DSA-65+Ed25519) signatures with both halves
//! held on a YubiKey PIV applet.
//!
//! The whole point: Sequoia's `Signer` trait receives the *digest*, so all the
//! v6 hashing (salt first, CRLF canonicalisation, hashed subpacket area,
//! trailer) is Sequoia's job. This program only has to perform two `C_Sign`
//! calls and hand back the two raw signatures. No fork of Sequoia is needed.
//!
//! Milestone 4 of the plan in ../README.md: emit a bare public key packet and
//! a detached signature, so signing can be validated before any certificate
//! machinery exists.
//!
//!   PIV_PIN=<your-piv-pin> cargo run -- \
//!       --module ../../libykcs11.dylib \
//!       --message /tmp/msg.txt --pubkey /tmp/bare.pgp --sig /tmp/sig.pgp
//!
//! then:
//!   ../pgp-verify-harness.sh --cert /tmp/bare.pgp --sig /tmp/sig.pgp \
//!       --message /tmp/msg.txt --module ../../libykcs11.dylib

use std::ffi::c_void;
use std::os::raw::c_ulong;

use anyhow::{anyhow, bail, Context, Result};
use sequoia_openpgp as openpgp;
use openpgp::crypto::{mpi, Signer};
use openpgp::packet::key::{Key6, PublicParts, PrimaryRole, UnspecifiedRole};
use openpgp::packet::{signature::SignatureBuilder, Key, Packet, UserID};
use openpgp::serialize::{Marshal, Serialize};
use openpgp::types::{HashAlgorithm, KeyFlags, PublicKeyAlgorithm, SignatureType};
use openpgp::Cert;

// ---------------------------------------------------------------- PKCS#11
type CkUlong = c_ulong;
type CkRv = CkUlong;

const CKA_CLASS: CkUlong = 0x00;
const CKA_KEY_TYPE: CkUlong = 0x100;
const CKA_ID: CkUlong = 0x102;
const CKA_VALUE: CkUlong = 0x11;
const CKA_EC_POINT: CkUlong = 0x181;
const CKO_PUBLIC_KEY: CkUlong = 0x02;
const CKO_PRIVATE_KEY: CkUlong = 0x03;
const CKK_ML_DSA: CkUlong = 0x4A;
const CKK_EC_EDWARDS: CkUlong = 0x40;
const CKM_ML_DSA: CkUlong = 0x1D;
const CKM_EDDSA: CkUlong = 0x1057;
const CKU_USER: CkUlong = 1;
const CKU_CONTEXT_SPECIFIC: CkUlong = 2;
const CKF_SERIAL_SESSION: CkUlong = 0x04;
const CKF_RW_SESSION: CkUlong = 0x02;
const CKR_OK: CkRv = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct CkAttribute {
    type_: CkUlong,
    p_value: *mut c_void,
    ul_value_len: CkUlong,
}

#[repr(C)]
struct CkMechanism {
    mechanism: CkUlong,
    p_parameter: *mut c_void,
    ul_parameter_len: CkUlong,
}

/// Minimal PKCS#11 binding. Note there is no mechanism-parameter handling:
/// RFC 9980 specifies an *empty* ML-DSA context, so plain CKM_ML_DSA with no
/// parameters is exactly right. (The SSH composite needs a non-empty context
/// and therefore CK_SIGN_ADDITIONAL_CONTEXT; OpenPGP does not.)
struct P11 {
    _lib: libloading::Library,
    session: CkUlong,
    f: Funcs,
}

struct Funcs {
    get_slot_list: unsafe extern "C" fn(u8, *mut CkUlong, *mut CkUlong) -> CkRv,
    open_session: unsafe extern "C" fn(CkUlong, CkUlong, *mut c_void, *mut c_void, *mut CkUlong) -> CkRv,
    login: unsafe extern "C" fn(CkUlong, CkUlong, *const u8, CkUlong) -> CkRv,
    find_init: unsafe extern "C" fn(CkUlong, *mut CkAttribute, CkUlong) -> CkRv,
    find: unsafe extern "C" fn(CkUlong, *mut CkUlong, CkUlong, *mut CkUlong) -> CkRv,
    find_final: unsafe extern "C" fn(CkUlong) -> CkRv,
    get_attr: unsafe extern "C" fn(CkUlong, CkUlong, *mut CkAttribute, CkUlong) -> CkRv,
    sign_init: unsafe extern "C" fn(CkUlong, *mut CkMechanism, CkUlong) -> CkRv,
    sign: unsafe extern "C" fn(CkUlong, *const u8, CkUlong, *mut u8, *mut CkUlong) -> CkRv,
}

macro_rules! sym {
    ($lib:expr, $name:literal) => {
        *unsafe { $lib.get::<_>($name) }
            .with_context(|| format!("missing PKCS#11 symbol {}", stringify!($name)))?
    };
}

fn ck(rv: CkRv, what: &str) -> Result<()> {
    if rv == CKR_OK { Ok(()) } else { bail!("{what} failed: 0x{rv:x}") }
}

impl P11 {
    fn open(path: &str) -> Result<Self> {
        let lib = unsafe { libloading::Library::new(path) }
            .with_context(|| format!("cannot load {path}"))?;
        let init: unsafe extern "C" fn(*mut c_void) -> CkRv = sym!(lib, b"C_Initialize");
        ck(unsafe { init(std::ptr::null_mut()) }, "C_Initialize")?;
        let f = Funcs {
            get_slot_list: sym!(lib, b"C_GetSlotList"),
            open_session: sym!(lib, b"C_OpenSession"),
            login: sym!(lib, b"C_Login"),
            find_init: sym!(lib, b"C_FindObjectsInit"),
            find: sym!(lib, b"C_FindObjects"),
            find_final: sym!(lib, b"C_FindObjectsFinal"),
            get_attr: sym!(lib, b"C_GetAttributeValue"),
            sign_init: sym!(lib, b"C_SignInit"),
            sign: sym!(lib, b"C_Sign"),
        };
        let mut n: CkUlong = 0;
        ck(unsafe { (f.get_slot_list)(1, std::ptr::null_mut(), &mut n) }, "C_GetSlotList")?;
        let mut slots = vec![0 as CkUlong; n as usize];
        ck(unsafe { (f.get_slot_list)(1, slots.as_mut_ptr(), &mut n) }, "C_GetSlotList")?;
        let slot = *slots.first().ok_or_else(|| anyhow!("no token present"))?;
        let mut session: CkUlong = 0;
        ck(unsafe {
            (f.open_session)(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                             std::ptr::null_mut(), std::ptr::null_mut(), &mut session)
        }, "C_OpenSession")?;
        Ok(P11 { _lib: lib, session, f })
    }

    fn login(&self, pin: &[u8], user: CkUlong) -> Result<()> {
        let rv = unsafe { (self.f.login)(self.session, user, pin.as_ptr(), pin.len() as CkUlong) };
        // 0x100 = CKR_USER_ALREADY_LOGGED_IN
        if rv == CKR_OK || rv == 0x100 { Ok(()) } else { bail!("C_Login({user}) failed: 0x{rv:x}") }
    }

    fn find(&self, template: &[(CkUlong, Vec<u8>)]) -> Result<Option<CkUlong>> {
        let mut vals: Vec<Vec<u8>> = template.iter().map(|(_, v)| v.clone()).collect();
        let mut attrs: Vec<CkAttribute> = template.iter().zip(vals.iter_mut())
            .map(|((t, _), v)| CkAttribute {
                type_: *t,
                p_value: v.as_mut_ptr() as *mut c_void,
                ul_value_len: v.len() as CkUlong,
            }).collect();
        ck(unsafe { (self.f.find_init)(self.session, attrs.as_mut_ptr(), attrs.len() as CkUlong) },
           "C_FindObjectsInit")?;
        let (mut h, mut got): (CkUlong, CkUlong) = (0, 0);
        ck(unsafe { (self.f.find)(self.session, &mut h, 1, &mut got) }, "C_FindObjects")?;
        ck(unsafe { (self.f.find_final)(self.session) }, "C_FindObjectsFinal")?;
        Ok(if got > 0 { Some(h) } else { None })
    }

    fn attr(&self, obj: CkUlong, ty: CkUlong) -> Result<Vec<u8>> {
        let mut a = [CkAttribute { type_: ty, p_value: std::ptr::null_mut(), ul_value_len: 0 }];
        ck(unsafe { (self.f.get_attr)(self.session, obj, a.as_mut_ptr(), 1) }, "C_GetAttributeValue")?;
        let mut buf = vec![0u8; a[0].ul_value_len as usize];
        a[0].p_value = buf.as_mut_ptr() as *mut c_void;
        ck(unsafe { (self.f.get_attr)(self.session, obj, a.as_mut_ptr(), 1) }, "C_GetAttributeValue")?;
        Ok(buf)
    }

    fn do_sign(&self, obj: CkUlong, mech: CkUlong, data: &[u8], pin: &[u8]) -> Result<Vec<u8>> {
        let mut m = CkMechanism { mechanism: mech, p_parameter: std::ptr::null_mut(), ul_parameter_len: 0 };
        ck(unsafe { (self.f.sign_init)(self.session, &mut m, obj) }, "C_SignInit")?;
        // PIV 9C is PIN-policy ALWAYS: re-present the PIN between init and sign.
        let _ = self.login(pin, CKU_CONTEXT_SPECIFIC);
        let mut n: CkUlong = 0;
        ck(unsafe { (self.f.sign)(self.session, data.as_ptr(), data.len() as CkUlong,
                                  std::ptr::null_mut(), &mut n) }, "C_Sign(size)")?;
        let mut out = vec![0u8; n as usize];
        ck(unsafe { (self.f.sign)(self.session, data.as_ptr(), data.len() as CkUlong,
                                  out.as_mut_ptr(), &mut n) }, "C_Sign")?;
        out.truncate(n as usize);
        Ok(out)
    }
}

fn ul(v: CkUlong) -> Vec<u8> { v.to_ne_bytes().to_vec() }

// ----------------------------------------------------------------- signer
struct YubiKeySigner {
    p11: P11,
    public: Key<PublicParts, UnspecifiedRole>,
    ed_priv: CkUlong,
    ml_priv: CkUlong,
    pin: Vec<u8>,
}

impl Signer for YubiKeySigner {
    fn public(&self) -> &Key<PublicParts, UnspecifiedRole> {
        &self.public
    }

    /// RFC 9980 requires at least a 256-bit digest; the default list permits
    /// SHA-1, which a verifier must reject.
    fn acceptable_hashes(&self) -> &[HashAlgorithm] {
        &[HashAlgorithm::SHA256, HashAlgorithm::SHA384, HashAlgorithm::SHA512]
    }

    fn sign(&mut self, _hash_algo: HashAlgorithm, digest: &[u8])
            -> openpgp::Result<mpi::Signature>
    {
        // Both halves sign the SAME digest, with empty contexts (RFC 9980
        // s5.2.2). Sequoia already applied salt, canonicalisation and trailer.
        let eddsa = self.p11.do_sign(self.ed_priv, CKM_EDDSA, digest, &self.pin)?;
        let mldsa = self.p11.do_sign(self.ml_priv, CKM_ML_DSA, digest, &self.pin)?;
        let eddsa: [u8; 64] = eddsa.as_slice().try_into()
            .map_err(|_| anyhow!("Ed25519 signature is {} B, want 64", eddsa.len()))?;
        let mldsa: [u8; 3309] = mldsa.as_slice().try_into()
            .map_err(|_| anyhow!("ML-DSA signature is {} B, want 3309", mldsa.len()))?;
        Ok(mpi::Signature::MLDSA65_Ed25519 {
            eddsa: Box::new(eddsa),
            mldsa: Box::new(mldsa),
        })
    }
}

/// An OpenPGP fingerprint hashes the key material *and* the creation time, so
/// using `now()` would mint a new identity on every run. Pinning it makes the
/// certificate reproducible: same token, same fingerprint, always.
/// 2026-01-01T00:00:00Z.
const DEFAULT_CREATED: u64 = 1767225600;

// ------------------------------------------------------------------- main
fn arg(name: &str, default: Option<&str>) -> Result<String> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == name) {
        return args.get(i + 1).cloned()
            .ok_or_else(|| anyhow!("{name} needs a value"));
    }
    default.map(str::to_string).ok_or_else(|| anyhow!("missing required argument {name}"))
}

fn main() -> Result<()> {
    let module = arg("--module", None)?;
    let msg_path = arg("--message", None)?;
    let pub_path = arg("--pubkey", Some("/tmp/bare.pgp"))?;
    let sig_path = arg("--sig", Some("/tmp/sig.pgp"))?;
    let cert_path = arg("--cert", Some("/tmp/cert.pgp"))?;
    let userid = arg("--userid", Some("YubiKey PQ <pq@example.org>"))?;
    let created: u64 = arg("--created", Some(&DEFAULT_CREATED.to_string()))?
        .parse().context("--created wants a Unix timestamp")?;
    let created = std::time::UNIX_EPOCH + std::time::Duration::from_secs(created);
    let ml_id = u8::from_str_radix(&arg("--mldsa-id", Some("02"))?, 16)?;
    let ed_id = u8::from_str_radix(&arg("--ed25519-id", Some("01"))?, 16)?;
    let print_key_only = std::env::args().any(|a| a == "--print-key");

    let p11 = P11::open(&module)?;

    // Public halves first: PKCS#11 public objects need no PIN.
    let ed_pub = p11.find(&[(CKA_CLASS, ul(CKO_PUBLIC_KEY)),
                            (CKA_KEY_TYPE, ul(CKK_EC_EDWARDS)),
                            (CKA_ID, vec![ed_id])])?
        .ok_or_else(|| anyhow!("no Ed25519 public key with CKA_ID {ed_id:02x}"))?;
    let ml_pub = p11.find(&[(CKA_CLASS, ul(CKO_PUBLIC_KEY)),
                            (CKA_KEY_TYPE, ul(CKK_ML_DSA)),
                            (CKA_ID, vec![ml_id])])?
        .ok_or_else(|| anyhow!("no ML-DSA public key with CKA_ID {ml_id:02x}"))?;

    let raw = p11.attr(ed_pub, CKA_EC_POINT)?;
    // Edwards CKA_EC_POINT is an OCTET STRING: 04 20 || 32 bytes
    let ed_bytes = if raw.len() == 34 && raw[0] == 0x04 { &raw[2..] } else { &raw[..] };
    let eddsa: [u8; 32] = ed_bytes.try_into()
        .map_err(|_| anyhow!("Ed25519 public key is {} B, want 32", ed_bytes.len()))?;
    let ml_bytes = p11.attr(ml_pub, CKA_VALUE)?;
    let mldsa: [u8; 1952] = ml_bytes.as_slice().try_into()
        .map_err(|_| anyhow!("ML-DSA public key is {} B, want 1952", ml_bytes.len()))?;
    eprintln!("ML-DSA-65 : CKA_ID {ml_id:02x}, pk {} B", ml_bytes.len());
    eprintln!("Ed25519   : CKA_ID {ed_id:02x}, pk {} B", ed_bytes.len());

    // A v6 key packet; alg 30 is v6-only.
    let key: Key<PublicParts, PrimaryRole> = Key6::new(
        created,
        PublicKeyAlgorithm::MLDSA65_Ed25519,
        mpi::PublicKey::MLDSA65_Ed25519 { eddsa: Box::new(eddsa), mldsa: Box::new(mldsa) },
    )?.into();
    eprintln!("fingerprint: {}", key.fingerprint());

    {
        // Public objects need no PIN, so the key packet can be written and
        // inspected without unlocking the token.
        let mut f = std::fs::File::create(&pub_path)?;
        Marshal::serialize(&Packet::from(key.clone()), &mut f)?;
        eprintln!("wrote {pub_path}");
    }
    if print_key_only {
        return Ok(());
    }

    let pin = std::env::var("PIV_PIN")
        .context("set PIV_PIN (this is a spike; a real tool would prompt)")?
        .into_bytes();
    p11.login(&pin, CKU_USER)?;
    let ed_priv = p11.find(&[(CKA_CLASS, ul(CKO_PRIVATE_KEY)), (CKA_ID, vec![ed_id])])?
        .ok_or_else(|| anyhow!("Ed25519 private key object not found"))?;
    let ml_priv = p11.find(&[(CKA_CLASS, ul(CKO_PRIVATE_KEY)), (CKA_ID, vec![ml_id])])?
        .ok_or_else(|| anyhow!("ML-DSA private key object not found"))?;

    let mut signer = YubiKeySigner {
        p11,
        public: key.clone().role_into_unspecified(),
        ed_priv, ml_priv, pin,
    };

    // --- certificate -------------------------------------------------
    // A usable certificate needs self-signatures, and every one of them is
    // made BY the primary key -- that is, by this same token-backed Signer.
    // Primary does both roles here; there are no subkeys.
    let flags = KeyFlags::empty().set_certification().set_signing();

    let dk_sig = SignatureBuilder::new(SignatureType::DirectKey)
        .set_key_flags(flags.clone())?
        .sign_direct_key(&mut signer, &key)?;
    eprintln!("direct-key self-signature: ok");

    let uid = UserID::from(userid.as_str());
    let uid_sig = SignatureBuilder::new(SignatureType::PositiveCertification)
        .set_key_flags(flags)?
        .sign_userid_binding(&mut signer, &key, &uid)?;
    eprintln!("user ID binding signature: ok");

    let cert = Cert::from_packets(vec![
        Packet::from(key.clone()),
        Packet::from(dk_sig),
        Packet::from(uid),
        Packet::from(uid_sig),
    ].into_iter())?;
    let mut f = std::fs::File::create(&cert_path)?;
    Serialize::serialize(&cert, &mut f)?;
    eprintln!("wrote {cert_path}");

    // --- detached document signature -----------------------------------
    let msg = std::fs::read(&msg_path)?;
    let sig = SignatureBuilder::new(SignatureType::Binary)
        .sign_message(&mut signer, &msg)?;

    let mut f = std::fs::File::create(&sig_path)?;
    Marshal::serialize(&Packet::from(sig), &mut f)?;
    eprintln!("wrote {sig_path}");
    Ok(())
}
