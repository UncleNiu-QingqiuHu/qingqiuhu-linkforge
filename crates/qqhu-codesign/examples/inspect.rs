use qqhu_codesign::{cert, pe, pkcs7};
fn main() {
    let path = std::env::args().nth(1).unwrap();
    let data = std::fs::read(&path).unwrap();
    let digest = pe::authenticode_digest(&data).unwrap();
    println!("digest {}", hex::encode(&digest));
    let p7 = pe::extract_cert_table(&data).unwrap().unwrap();
    match pkcs7::parse_and_verify(&p7, &digest) {
        Ok(p) => {
            println!("sig_verified={} content_digest_ok={} certs={} token={}", p.signature_verified, p.content_digest_ok, p.all_certs.len(), p.timestamp_token.is_some());
            use sha2::{Digest,Sha256};
            println!(" spc_len={} spc_sha={} md_attr={}", p.spc_der.len(), hex::encode(Sha256::digest(&p.spc_der)), hex::encode(&p.message_digest_attr));
            println!(" spc_der={}", hex::encode(&p.spc_der));
            for c in &p.all_certs { if let Ok(i)=cert::parse_cert(c) { println!(" cert: {} (is_ca={})", i.subject, i.is_ca); } }
            if let Some(t) = &p.timestamp_token { match qqhu_codesign::timestamp::parse_timestamp_token(t) { Ok(ts)=>println!(" ts: {:?} sig_ok={} imprint={}", ts.gen_time, ts.token_signature_ok, hex::encode(&ts.hashed_message)), Err(e)=>println!(" ts err: {e}") } }
        }
        Err(e) => println!("parse err: {e}"),
    }
}
