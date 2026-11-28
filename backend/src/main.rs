//! YubiVault: Shamir 2-of-3 custody of an Ed25519 seed (+ derived AES-256-GCM key)
//! with a hash-chained, signed, append-only audit log in Postgres.
use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use axum::{extract::{Path, State}, http::StatusCode, response::{IntoResponse, Response}, routing::{get, post}, Json, Router};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc, time::{Duration, SystemTime, UNIX_EPOCH}};
use tokio::sync::Mutex;
use tokio_postgres::{Client, NoTls, Transaction};
use zeroize::{Zeroize, Zeroizing};

const PLAINTEXT: &str = "[WHEN YOU SEE THIS, IT PROVES THE BUILT-IN SELF-TEST (BIST) PASSED] ROOT-OF-TRUST RELEASE CODE: AURORA-7F3A-9C21-0B4E // 2 of 3 custodians are present, all 6 self-tests passed before this was decrypted, and this moment is on the permanent record.";
const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS audit_log(
  seq BIGINT PRIMARY KEY, ts BIGINT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL,
  payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL, sig TEXT NOT NULL);
CREATE OR REPLACE FUNCTION audit_immutable() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'audit_log is append-only: % blocked by trigger', TG_OP; END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS audit_no_mutate ON audit_log;
CREATE TRIGGER audit_no_mutate BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_immutable();
DROP TRIGGER IF EXISTS audit_no_truncate ON audit_log;
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION audit_immutable();
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vault(id INT PRIMARY KEY CHECK (id = 1), version INT NOT NULL, public_key TEXT NOT NULL, blob BYTEA NOT NULL);
CREATE TABLE IF NOT EXISTS devices(idx INT PRIMARY KEY, share BYTEA NOT NULL, commitment TEXT NOT NULL, serial TEXT NOT NULL);
"#;

// ---------- errors ----------
struct AppErr(StatusCode, String);
impl<E: std::fmt::Display> From<E> for AppErr {
    fn from(e: E) -> Self { AppErr(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()) }
}
impl IntoResponse for AppErr {
    fn into_response(self) -> Response { (self.0, Json(json!({"error": self.1}))).into_response() }
}
type R = Result<Json<Value>, AppErr>;

// ---------- GF(256) Shamir, threshold 2, 3 shares (x = 1..3) ----------
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b > 0 {
        if b & 1 == 1 { p ^= a; }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 { a ^= 0x1b; }
        b >>= 1;
    }
    p
}
fn ginv(a: u8) -> u8 { let mut r = 1u8; for _ in 0..254 { r = gmul(r, a); } r } // a^254 = a^-1
fn split(secret: &[u8; 32]) -> Zeroizing<[[u8; 32]; 3]> {
    let mut coef = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *coef);
    let mut out = Zeroizing::new([[0u8; 32]; 3]);
    for i in 0..3 { for j in 0..32 { out[i][j] = secret[j] ^ gmul(coef[j], (i + 1) as u8); } }
    out
}
fn combine(x1: u8, y1: &[u8], x2: u8, y2: &[u8]) -> Zeroizing<[u8; 32]> {
    let inv = ginv(x1 ^ x2);
    let (l1, l2) = (gmul(x2, inv), gmul(x1, inv));
    let mut s = Zeroizing::new([0u8; 32]);
    for j in 0..32 { s[j] = gmul(y1[j], l1) ^ gmul(y2[j], l2); }
    s
}
fn commit(idx: usize, share: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"yk-share-commit"); h.update([idx as u8]); h.update(share);
    hex::encode(h.finalize())
}

/// Volatile read-back so the compiler cannot optimise the check away.
fn all_zero(b: &[u8]) -> bool { b.iter().all(|x| unsafe { std::ptr::read_volatile(x) } == 0) }

// ---------- key material ----------
fn derive(seed: &[u8; 32]) -> (SigningKey, Zeroizing<[u8; 32]>) {
    let hk = Hkdf::<Sha256>::new(Some(b"yubivault-v1"), seed);
    let mut k = Zeroizing::new([0u8; 32]);
    hk.expand(b"aes-256-gcm", &mut *k).expect("hkdf");
    (SigningKey::from_bytes(seed), k)
}
fn pubhex(sk: &SigningKey) -> String { hex::encode(sk.verifying_key().to_bytes()) }
fn enc(key: &[u8; 32], ver: i32, pt: &[u8]) -> Vec<u8> {
    let c = Aes256Gcm::new_from_slice(key).unwrap();
    let mut n = [0u8; 12];
    OsRng.fill_bytes(&mut n);
    let aad = format!("vault-v{ver}");
    let ct = c.encrypt(Nonce::from_slice(&n), Payload { msg: pt, aad: aad.as_bytes() }).unwrap();
    [n.to_vec(), ct].concat()
}
fn dec(key: &[u8; 32], ver: i32, blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < 28 { return Err("blob too short".into()); }
    let c = Aes256Gcm::new_from_slice(key).unwrap();
    let aad = format!("vault-v{ver}");
    c.decrypt(Nonce::from_slice(&blob[..12]), Payload { msg: &blob[12..], aad: aad.as_bytes() })
        .map_err(|_| "AES-GCM authentication failed".to_string())
}

// ---------- built-in self-test ----------
fn bist(inject: bool, seed: &[u8; 32], vault_pub: &str) -> Vec<Value> {
    let t = |name: &str, pass: bool, detail: &str| json!({"name": name, "pass": pass, "detail": detail});
    let mut v = vec![];
    // 1. SHA-256 KAT (FIPS 180-4 "abc")
    let mut exp = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string();
    if inject { exp.replace_range(0..2, "00"); }
    let ok = hex::encode(Sha256::digest(b"abc")) == exp;
    v.push(t("SHA-256 known-answer test", ok, if ok { "digest of \"abc\" matches FIPS 180-4 vector" } else { "DIGEST MISMATCH (fault injected)" }));
    // 2. Ed25519 KAT (RFC 8032 test 1)
    let kseed: [u8; 32] = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap().try_into().unwrap();
    let ok = pubhex(&SigningKey::from_bytes(&kseed)) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    v.push(t("Ed25519 known-answer test", ok, if ok { "public key matches RFC 8032 test vector 1" } else { "public key mismatch" }));
    // 3. AES-GCM round trip + tamper rejection
    let k = [7u8; 32];
    let blob = enc(&k, 0, b"bist");
    let mut bad = blob.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let ok = dec(&k, 0, &blob).map(|p| p == b"bist").unwrap_or(false) && dec(&k, 0, &bad).is_err();
    v.push(t("AES-256-GCM round trip + tamper rejection", ok, if ok { "decrypts; a single flipped bit is rejected" } else { "AEAD behaviour incorrect" }));
    // 4. Entropy health (monobit + repetition count) on fresh OS randomness
    let mut r = [0u8; 64];
    OsRng.fill_bytes(&mut r);
    let ones: u32 = r.iter().map(|b| b.count_ones()).sum();
    let rep = r.windows(4).any(|w| w.iter().all(|b| *b == w[0]));
    let ok = (200..=312).contains(&ones) && !rep;
    v.push(t("Entropy health (monobit + repetition)", ok, if ok { "512 fresh bits look random" } else { "entropy source degraded" }));
    // 5. Shamir reconstruction KAT
    let sec = [0x42u8; 32];
    let s = split(&sec);
    let ok = [(0usize, 1usize), (0, 2), (1, 2)].iter().all(|(a, b)| *combine((*a + 1) as u8, &s[*a], (*b + 1) as u8, &s[*b]) == sec);
    v.push(t("Shamir reconstruction (all 3 key pairs)", ok, if ok { "every 2-of-3 pair recovers the secret" } else { "reconstruction failed" }));
    // 6. Integrity: reconstructed seed must match the vault public key
    let ok = pubhex(&SigningKey::from_bytes(seed)) == vault_pub;
    v.push(t("Key integrity vs. vault public key", ok, if ok { "reconstructed key matches stored public key" } else { "reconstructed key does NOT match" }));
    v
}
fn all_pass(t: &[Value]) -> bool { t.iter().all(|x| x["pass"] == true) }

// ---------- audit log ----------
fn now_ms() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64 }
fn chain_hash(prev: &str, seq: i64, ts: i64, kind: &str, sev: &str, payload: &str) -> String {
    hex::encode(Sha256::digest(format!("{prev}|{seq}|{ts}|{kind}|{sev}|{payload}").as_bytes()))
}
async fn append(tx: &Transaction<'_>, key: &SigningKey, kind: &str, sev: &str, payload: Value) -> Result<(), AppErr> {
    tx.execute("SELECT pg_advisory_xact_lock(4242)", &[]).await?;
    let last = tx.query_opt("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1", &[]).await?;
    let (seq, prev): (i64, String) = match last { Some(r) => (r.get::<_, i64>(0) + 1, r.get(1)), None => (1, ZERO_HASH.to_string()) };
    let ts = now_ms();
    let p = payload.to_string();
    let hash = chain_hash(&prev, seq, ts, kind, sev, &p);
    let sig = hex::encode(key.sign(hash.as_bytes()).to_bytes());
    tx.execute("INSERT INTO audit_log(seq,ts,kind,severity,payload,prev_hash,hash,sig) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
        &[&seq, &ts, &kind, &sev, &p, &prev, &hash, &sig]).await?;
    Ok(())
}
async fn log1(db: &mut Client, key: &SigningKey, kind: &str, sev: &str, payload: Value) -> Result<(), AppErr> {
    let tx = db.transaction().await?;
    append(&tx, key, kind, sev, payload).await?;
    tx.commit().await?;
    Ok(())
}

// ---------- state ----------
struct Inner {
    db: Client,
    plugged: [bool; 3],
    secret: Option<Zeroizing<[u8; 32]>>,
    plain: Option<Zeroizing<Vec<u8>>>,
    inject: bool,
    bist: Option<Value>,
    audit: SigningKey,
    note: Option<String>,
    last_wipe: Option<Value>,
}
type S = Arc<Mutex<Inner>>;

async fn snapshot(i: &Inner) -> R {
    let v = i.db.query_one("SELECT version, public_key, blob FROM vault WHERE id=1", &[]).await?;
    let (ver, pubk, blob): (i32, String, Vec<u8>) = (v.get(0), v.get(1), v.get(2));
    let d = i.db.query("SELECT idx, commitment, serial FROM devices ORDER BY idx", &[]).await?;
    let devices: Vec<Value> = d.iter().map(|r| {
        let idx: i32 = r.get(0);
        json!({"idx": idx, "serial": r.get::<_, String>(2), "commitment": r.get::<_, String>(1), "plugged": i.plugged[idx as usize]})
    }).collect();
    let h = i.db.query_opt("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1", &[]).await?;
    let (len, head) = match h { Some(r) => (r.get::<_, i64>(0), r.get::<_, String>(1)), None => (0, ZERO_HASH.into()) };
    Ok(Json(json!({
        "devices": devices, "threshold": 2, "unlocked": i.secret.is_some(),
        "vault_version": ver, "public_key": pubk, "ciphertext": hex::encode(&blob), "plain_len": blob.len() - 28,
        "plaintext": i.plain.as_ref().map(|p| String::from_utf8_lossy(p).to_string()),
        "bist": i.bist, "inject_fault": i.inject, "log_len": len, "log_head": head,
        "audit_public_key": pubhex(&i.audit), "note": i.note, "last_wipe": i.last_wipe,
    })))
}

/// Re-evaluate custody: quorum -> reconstruct -> BIST -> decrypt, or fall below quorum -> zeroize.
async fn evaluate(i: &mut Inner) -> Result<(), AppErr> {
    let present: Vec<usize> = (0..3).filter(|k| i.plugged[*k]).collect();
    if present.len() < 2 {
        i.bist = None; // stale self-test results must not outlive the quorum
        if i.secret.is_some() {
            let mut secret = i.secret.take().unwrap();
            let mut plain = i.plain.take().unwrap_or_else(|| Zeroizing::new(Vec::new()));
            let plen = plain.len();
            secret.zeroize();
            plain.as_mut_slice().zeroize();
            let seed_ok = all_zero(&secret[..]);
            let plain_ok = plain.len() == plen && all_zero(&plain);
            let ok = seed_ok && plain_ok;
            drop(secret);
            drop(plain);
            let w = json!({
                "verified": ok, "seed_bytes": 32, "plaintext_bytes": plen,
                "seed_readback_all_zero": seed_ok, "plaintext_readback_all_zero": plain_ok,
                "method": "explicit zeroize, then a volatile read-back of every byte before the buffer is freed",
                "reason": "quorum lost",
                "covered": "reconstructed seed, plaintext buffer, share copies. The AES key and signing key are never stored: they are wiped on drop right after use.",
                "not_covered": "copies inside the Postgres driver / allocator, and the copy already sent to the browser"});
            i.last_wipe = Some(w.clone());
            log1(&mut i.db, &i.audit, if ok { "ZEROIZED" } else { "ZEROIZE_FAILED" }, if ok { "INFO" } else { "ALERT" }, w).await?;
        }
        return Ok(());
    }
    if i.secret.is_some() { return Ok(()); }
    let rows = i.db.query("SELECT share, serial FROM devices ORDER BY idx", &[]).await?;
    let shares: Vec<Zeroizing<Vec<u8>>> = rows.iter().map(|r| Zeroizing::new(r.get::<_, Vec<u8>>(0))).collect();
    let serials: Vec<String> = rows.iter().map(|r| r.get(1)).collect();
    log1(&mut i.db, &i.audit, "QUORUM_REACHED", "INFO", json!({"threshold":"2 of 3","devices":[&serials[present[0]], &serials[present[1]]]})).await?;
    let (a, b) = (present[0], present[1]);
    let seed = combine((a + 1) as u8, &shares[a], (b + 1) as u8, &shares[b]);
    let v = i.db.query_one("SELECT version, public_key, blob FROM vault WHERE id=1", &[]).await?;
    let (ver, pubk, blob): (i32, String, Vec<u8>) = (v.get(0), v.get(1), v.get(2));
    let tests = bist(i.inject, &seed, &pubk);
    let pass = all_pass(&tests);
    i.bist = Some(json!(tests));
    if !pass {
        log1(&mut i.db, &i.audit, "BIST_FAILED", "ALERT", json!({"tests": tests})).await?;
        let mut seed = seed;
        seed.zeroize();
        let wiped = all_zero(&seed[..]);
        log1(&mut i.db, &i.audit, "DECRYPT_REFUSED", "ALERT", json!({"reason":"built-in self-test failed; reconstructed seed discarded","seed_wipe_verified": wiped})).await?;
        return Ok(());
    }
    log1(&mut i.db, &i.audit, "BIST_PASSED", "INFO", json!({"tests": tests.len(), "all_passed": true})).await?;
    let (_, aes) = derive(&seed);
    let pt = dec(&aes, ver, &blob)?;
    i.plain = Some(Zeroizing::new(pt));
    i.secret = Some(seed);
    i.last_wipe = None;
    log1(&mut i.db, &i.audit, "DECRYPTED", "INFO", json!({"vault_version": ver, "plaintext_logged": false})).await?;
    Ok(())
}

// ---------- handlers ----------
async fn get_state(State(s): State<S>) -> R { let g = s.lock().await; snapshot(&g).await }

#[derive(Deserialize)] struct PlugBody { plugged: bool }
async fn plug(State(s): State<S>, Path(idx): Path<usize>, Json(b): Json<PlugBody>) -> R {
    let mut g = s.lock().await;
    let i: &mut Inner = &mut g;
    if idx > 2 { return Err(AppErr(StatusCode::BAD_REQUEST, "no such device".into())); }
    if b.plugged == i.plugged[idx] { return snapshot(i).await; }
    let r = i.db.query_one("SELECT share, commitment, serial FROM devices WHERE idx=$1", &[&(idx as i32)]).await?;
    let (share, c, serial): (Zeroizing<Vec<u8>>, String, String) = (Zeroizing::new(r.get::<_, Vec<u8>>(0)), r.get(1), r.get(2));
    if b.plugged {
        if commit(idx, &share) != c {
            log1(&mut i.db, &i.audit, "SHARE_REJECTED", "ALERT", json!({"device": serial, "reason": "share does not match its commitment"})).await?;
            return snapshot(i).await;
        }
        i.plugged[idx] = true;
        log1(&mut i.db, &i.audit, "DEVICE_INSERTED", "INFO", json!({"device": serial, "share_index": idx + 1, "share_commitment": c, "commitment_verified": true})).await?;
    } else {
        i.plugged[idx] = false;
        // Zeroize FIRST (inside evaluate) if this drops below quorum, then report any logging error.
        // A failed log write must never leave secrets in RAM.
        let logged = log1(&mut i.db, &i.audit, "DEVICE_REMOVED", "INFO", json!({"device": serial, "share_index": idx + 1})).await;
        let evald = evaluate(i).await;
        logged?; evald?;
        return snapshot(i).await;
    }
    evaluate(i).await?;
    snapshot(i).await
}

async fn retry(State(s): State<S>) -> R {
    let mut g = s.lock().await;
    let i: &mut Inner = &mut g;
    evaluate(i).await?;
    snapshot(i).await
}

#[derive(Deserialize)] struct FaultBody { on: bool }
async fn fault(State(s): State<S>, Json(b): Json<FaultBody>) -> R {
    let mut g = s.lock().await;
    let i: &mut Inner = &mut g;
    i.inject = b.on;
    log1(&mut i.db, &i.audit, if b.on { "CHAOS_BIST_FAULT_ARMED" } else { "CHAOS_BIST_FAULT_CLEARED" }, "WARN", json!({})).await?;
    // Clearing the fault with quorum still present and the vault still sealed: re-run the
    // self-test now, so the user does not have to press Retry or plug in a 3rd key.
    if !b.on { evaluate(i).await?; }
    snapshot(i).await
}

#[derive(Deserialize)] struct RotBody { crash: bool }
async fn rotate(State(s): State<S>, Json(b): Json<RotBody>) -> R {
    let mut g = s.lock().await;
    let i: &mut Inner = &mut g;
    if i.secret.is_none() {
        log1(&mut i.db, &i.audit, "ROTATION_REFUSED", "ALERT", json!({"reason": "vault is locked (no quorum / BIST not passed)"})).await?;
        return Err(AppErr(StatusCode::CONFLICT, "Rotation needs quorum and a passing self-test. Plug in 2 of 3 keys first.".into()));
    }
    let v = i.db.query_one("SELECT version, public_key FROM vault WHERE id=1", &[]).await?;
    let (ver, old_pub): (i32, String) = (v.get(0), v.get(1));
    let mut idb = [0u8; 4];
    OsRng.fill_bytes(&mut idb);
    let id = hex::encode(idb);
    // Write-ahead intent: committed on its own so it survives a crash of the real operation.
    log1(&mut i.db, &i.audit, "ROTATION_INTENT", "INFO", json!({"rotation_id": id, "from_version": ver})).await?;
    if b.crash {
        log1(&mut i.db, &i.audit, "CHAOS_CRASH_ARMED", "WARN", json!({
            "rotation_id": id,
            "what_happens": "SIMULATED POWER CUT: the backend will exit after writing the new key and shares, but BEFORE the transaction commits.",
            "expected_result": format!("PostgreSQL discards the whole transaction (new key, new shares and the 'committed' log entry together). The vault stays at v{ver}: no half-rotated state. This test exists to demonstrate atomicity, and only works while the vault is open."),
            "explanation": format!("SIMULATED POWER CUT armed. Expect: ROTATION_RECOVERED next, with the vault still at v{ver}.")})).await?;
    }
    let old_seed = i.secret.as_ref().unwrap().clone();
    let tests = bist(i.inject, &old_seed, &old_pub);
    if !all_pass(&tests) {
        let tx = i.db.transaction().await?;
        append(&tx, &i.audit, "BIST_FAILED", "ALERT", json!({"context":"rotation","tests": tests})).await?;
        append(&tx, &i.audit, "ROTATION_ABORTED", "ALERT", json!({"rotation_id": id, "reason": "self-test failed; vault untouched"})).await?;
        tx.commit().await?;
        return Err(AppErr(StatusCode::CONFLICT, "Self-test failed, rotation aborted. The vault was not touched.".into()));
    }
    let mut ns = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *ns);
    let (nsk, naes) = derive(&ns);
    let (osk, _) = derive(&old_seed);
    let new_pub = pubhex(&nsk);
    let nv = ver + 1;
    let pt = Zeroizing::new(i.plain.as_ref().unwrap().to_vec());
    let blob = enc(&naes, nv, &pt);
    let shares = split(&ns);
    let m1 = format!("ROTATE|{id}|v{ver}->v{nv}|new={new_pub}");
    let m2 = format!("ROTATE|{id}|v{ver}->v{nv}|old={old_pub}");
    let sig_old = hex::encode(osk.sign(m1.as_bytes()).to_bytes());
    let sig_new = hex::encode(nsk.sign(m2.as_bytes()).to_bytes());

    // ===== single atomic transaction: state change + its log entries commit together or not at all =====
    let tx = i.db.transaction().await?;
    append(&tx, &i.audit, "BIST_PASSED", "INFO", json!({"context":"rotation","rotation_id": id,"tests": tests.len()})).await?;
    let n = tx.execute("UPDATE vault SET version=$2, public_key=$3, blob=$4 WHERE id=1 AND version=$1", &[&ver, &nv, &new_pub, &blob]).await?;
    if n != 1 { return Err(AppErr(StatusCode::CONFLICT, "version check failed (concurrent rotation)".into())); } // tx dropped = rollback
    for k in 0..3usize {
        tx.execute("UPDATE devices SET share=$2, commitment=$3 WHERE idx=$1", &[&(k as i32), &&shares[k][..], &commit(k, &shares[k])]).await?;
    }
    append(&tx, &i.audit, "ROTATION_COMMITTED", "INFO", json!({
        "rotation_id": id, "from_version": ver, "to_version": nv, "old_public_key": old_pub, "new_public_key": new_pub,
        "signature_by_old_key": sig_old, "signature_by_new_key": sig_new, "shares_reissued": 3})).await?;
    if b.crash { std::process::exit(137); } // chaos: die with the transaction open -> Postgres rolls everything back
    tx.commit().await?;
    i.secret = Some(ns);
    i.bist = Some(json!(tests));
    snapshot(i).await
}

async fn get_log(State(s): State<S>) -> R {
    let g = s.lock().await;
    let rows = g.db.query("SELECT seq,ts,kind,severity,payload,prev_hash,hash,sig FROM audit_log ORDER BY seq", &[]).await?;
    let v: Vec<Value> = rows.iter().map(|r| json!({
        "seq": r.get::<_, i64>(0), "ts": r.get::<_, i64>(1), "kind": r.get::<_, String>(2), "severity": r.get::<_, String>(3),
        "payload": serde_json::from_str::<Value>(&r.get::<_, String>(4)).unwrap_or(Value::Null),
        "raw_payload": r.get::<_, String>(4),
        "prev_hash": r.get::<_, String>(5), "hash": r.get::<_, String>(6), "sig": r.get::<_, String>(7)})).collect();
    Ok(Json(json!(v)))
}

async fn verify(State(s): State<S>) -> R {
    let g = s.lock().await;
    let rows = g.db.query("SELECT seq,ts,kind,severity,payload,prev_hash,hash,sig FROM audit_log ORDER BY seq", &[]).await?;
    let vk = g.audit.verifying_key();
    let (mut prev, mut expect, mut first_bad) = (ZERO_HASH.to_string(), 1i64, Value::Null);
    let mut out = vec![];
    for r in &rows {
        let (seq, ts, kind, sev, p, ph, h, sig): (i64, i64, String, String, String, String, String, String) =
            (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5), r.get(6), r.get(7));
        let seq_ok = seq == expect;
        let link_ok = ph == prev;
        let hash_ok = chain_hash(&ph, seq, ts, &kind, &sev, &p) == h;
        let sig_ok = hex::decode(&sig).ok().and_then(|b| Signature::from_slice(&b).ok()).map(|sg| vk.verify(h.as_bytes(), &sg).is_ok()).unwrap_or(false);
        let ok = seq_ok && link_ok && hash_ok && sig_ok;
        if !ok && first_bad.is_null() { first_bad = json!(seq); }
        out.push(json!({"seq": seq, "ok": ok, "seq_ok": seq_ok, "link_ok": link_ok, "hash_ok": hash_ok, "sig_ok": sig_ok}));
        prev = h; expect = seq + 1;
    }
    Ok(Json(json!({"ok": first_bad.is_null(), "first_bad": first_bad, "entries": out})))
}

#[derive(Deserialize)] struct SeqBody { seq: i64 }
/// Attacker with DB-admin rights: disables the trigger, edits a row, re-enables it. The chain must expose it.
async fn tamper(State(s): State<S>, Json(b): Json<SeqBody>) -> R {
    let mut g = s.lock().await;
    let i: &mut Inner = &mut g;
    let tx = i.db.transaction().await?;
    tx.batch_execute("ALTER TABLE audit_log DISABLE TRIGGER audit_no_mutate").await?;
    let n = tx.execute("UPDATE audit_log SET payload = payload || ' /*forged*/' WHERE seq=$1", &[&b.seq]).await?;
    tx.batch_execute("ALTER TABLE audit_log ENABLE TRIGGER audit_no_mutate").await?;
    tx.commit().await?;
    Ok(Json(json!({"modified_rows": n})))
}
async fn try_update(State(s): State<S>) -> R {
    let mut g = s.lock().await;
    let i: &mut Inner = &mut g;
    let res = i.db.execute("UPDATE audit_log SET payload = payload WHERE seq = 1", &[]).await;
    let msg = match res {
        Err(e) => e.as_db_error().map(|d| d.message().to_string()).unwrap_or(e.to_string()),
        Ok(_) => "UPDATE succeeded (trigger missing!)".into(),
    };
    log1(&mut i.db, &i.audit, "MUTATION_BLOCKED", "ALERT", json!({"attempt":"UPDATE audit_log","database_said": msg})).await?;
    Ok(Json(json!({"database_said": msg})))
}
async fn bad_share(State(s): State<S>, Path(idx): Path<usize>) -> R {
    let mut g = s.lock().await;
    let i: &mut Inner = &mut g;
    if idx > 2 { return Err(AppErr(StatusCode::BAD_REQUEST, "no such device".into())); }
    let r = i.db.query_one("SELECT share, commitment, serial FROM devices WHERE idx=$1", &[&(idx as i32)]).await?;
    let (mut share, c, serial): (Zeroizing<Vec<u8>>, String, String) = (Zeroizing::new(r.get::<_, Vec<u8>>(0)), r.get(1), r.get(2));
    share[0] ^= 0x01; // attacker flips one bit
    let presented = commit(idx, &share);
    log1(&mut i.db, &i.audit, "SHARE_REJECTED", "ALERT", json!({"device": serial, "expected_commitment": c, "presented_commitment": presented, "reason":"tampered share"})).await?;
    snapshot(i).await
}

// ---------- startup ----------
async fn provision(db: &mut Client) -> Result<SigningKey, AppErr> {
    db.batch_execute(SCHEMA).await?;
    if let Some(r) = db.query_opt("SELECT v FROM meta WHERE k='audit_seed'", &[]).await? {
        let b = hex::decode(r.get::<_, String>(0))?;
        let a: [u8; 32] = b.try_into().map_err(|_| AppErr(StatusCode::INTERNAL_SERVER_ERROR, "bad audit seed".into()))?;
        return Ok(SigningKey::from_bytes(&a));
    }
    let mut aseed = [0u8; 32];
    OsRng.fill_bytes(&mut aseed);
    let audit = SigningKey::from_bytes(&aseed);
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *seed);
    let (sk, aes) = derive(&seed);
    let blob = enc(&aes, 1, PLAINTEXT.as_bytes());
    let shares = split(&seed);
    let tx = db.transaction().await?;
    tx.execute("INSERT INTO meta VALUES('audit_seed',$1)", &[&hex::encode(aseed)]).await?;
    tx.execute("INSERT INTO vault VALUES(1,1,$1,$2)", &[&pubhex(&sk), &blob]).await?;
    for k in 0..3usize {
        let serial = format!("YK5-{:04}-{:02X}", 4107 + k * 13, 0xA0 + k);
        tx.execute("INSERT INTO devices VALUES($1,$2,$3,$4)", &[&(k as i32), &&shares[k][..], &commit(k, &shares[k]), &serial]).await?;
    }
    append(&tx, &audit, "PROVISIONED", "INFO", json!({"scheme":"Shamir 2-of-3 over GF(256)","signature":"Ed25519","cipher":"AES-256-GCM (HKDF-SHA256 from seed)","vault_public_key": pubhex(&sk),"shares_issued":3})).await?;
    tx.commit().await?;
    Ok(audit)
}

/// Crash recovery: an INTENT with no outcome means the process died mid-operation.
async fn recover(db: &mut Client, key: &SigningKey) -> Result<Option<String>, AppErr> {
    let rows = db.query("SELECT kind, payload FROM audit_log WHERE kind LIKE 'ROTATION_%' ORDER BY seq", &[]).await?;
    let mut pending: HashMap<String, i64> = HashMap::new();
    for r in &rows {
        let kind: String = r.get(0);
        let p: Value = serde_json::from_str(&r.get::<_, String>(1)).unwrap_or(Value::Null);
        if let Some(id) = p["rotation_id"].as_str() {
            match kind.as_str() {
                "ROTATION_INTENT" => { pending.insert(id.to_string(), p["from_version"].as_i64().unwrap_or(0)); }
                "ROTATION_COMMITTED" | "ROTATION_ABORTED" | "ROTATION_RECOVERED" => { pending.remove(id); }
                _ => {}
            }
        }
    }
    let cur: i32 = db.query_one("SELECT version FROM vault WHERE id=1", &[]).await?.get(0);
    let mut note = None;
    for (id, from) in pending {
        let msg = format!("Rotation {id} was interrupted before COMMIT (the simulated power cut). PostgreSQL discarded the whole transaction: the new key, the new shares and the 'rotation committed' log entry were all discarded together. The vault stays at v{cur}, so there is no half-rotated state. All secrets in RAM were lost with the process, so every key reads as unplugged.");
        log1(db, key, "ROTATION_RECOVERED", "ALERT", json!({"rotation_id": id, "intent_from_version": from, "vault_version_now": cur, "vault_unchanged": from == cur as i64, "outcome": "rolled_back", "explanation": msg})).await?;
        note = Some(msg);
    }
    Ok(note)
}

#[tokio::main]
async fn main() {
    let url = std::env::var("DATABASE_URL").unwrap_or("postgres://vault:vault@db/vault".into());
    let mut client = loop {
        match tokio_postgres::connect(&url, NoTls).await {
            Ok((c, conn)) => {
                tokio::spawn(async move { if let Err(e) = conn.await { eprintln!("db connection lost: {e}"); std::process::exit(1); } });
                break c;
            }
            Err(e) => { eprintln!("waiting for db: {e}"); tokio::time::sleep(Duration::from_secs(1)).await; }
        }
    };
    let audit = provision(&mut client).await.map_err(|e| e.1).expect("provision");
    let note = recover(&mut client, &audit).await.map_err(|e| e.1).expect("recover");
    log1(&mut client, &audit, "BACKEND_STARTED", "INFO", json!({"all_devices":"unplugged","secrets_in_memory":false})).await.map_err(|e| e.1).expect("log");
    let restart_wipe = note.as_ref().map(|_| json!({
        "restart": true, "verified": false, "seed_bytes": 32, "plaintext_bytes": 0,
        "reason": "backend restarted after a crash",
        "not_covered": "n/a: the process died, so its RAM was released by the OS. No ZEROIZED entry can exist for a crash."}));
    let state: S = Arc::new(Mutex::new(Inner { db: client, plugged: [false; 3], secret: None, plain: None, inject: false, bist: None, audit, note, last_wipe: restart_wipe }));
    let api = Router::new()
        .route("/state", get(get_state))
        .route("/devices/:idx/plug", post(plug))
        .route("/evaluate", post(retry))
        .route("/rotate", post(rotate))
        .route("/log", get(get_log))
        .route("/verify", get(verify))
        .route("/chaos/bist-fault", post(fault))
        .route("/chaos/tamper", post(tamper))
        .route("/chaos/try-update", post(try_update))
        .route("/chaos/bad-share/:idx", post(bad_share));
    let app = Router::new().nest("/api", api).with_state(state);
    let l = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    println!("vault listening on :8080");
    axum::serve(l, app).await.unwrap();
}
