#![forbid(unsafe_code)]
use zenopq::{Randomness, Result, ml_dsa::MlDsaParam, ml_kem::MlKemParam, slh_dsa::SlhDsaParam};

fn main() -> Result<()> {
    let kem = MlKemParam::MlKem768;
    let (public, secret) = kem.keygen()?;
    let sender = kem.prepare_encaps_key(&public)?;
    let receiver = kem.prepare_decaps_key(&secret)?;
    let (ciphertext, shared) = sender.encaps()?;
    assert_eq!(receiver.decaps(&ciphertext)?, shared);

    let message = b"portable signing example";
    let context = b"trial";
    let dsa = MlDsaParam::MlDsa65;
    let (public, secret) = dsa.keygen()?;
    let prepared = dsa.prepare_secret_key(&secret)?;
    let signature = prepared.sign(message, context, Randomness::Os)?;
    assert!(dsa.verify(&public, message, context, &signature));

    let slh = SlhDsaParam::Sha2_128f;
    let (public, secret) = slh.keygen()?;
    let signature = slh.sign_hardened(&secret, message, context, Randomness::Os)?;
    assert!(slh.verify(&public, message, context, &signature));
    println!("Verified a shared secret and signatures from both families.");
    Ok(())
}
