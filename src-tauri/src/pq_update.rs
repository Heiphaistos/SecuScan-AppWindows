//! Couche post-quantique de la mise à jour (modèle commun, copié dans chaque appli Tauri).
//!
//! Le plugin Tauri vérifie l'installeur avec minisign (Ed25519). On ajoute une SECONDE signature, ML-DSA-65 (FIPS 204) :
//! `latest.json` porte un champ `pq_signature` = signature ML-DSA du message canonique ci-dessous (version, et pour chaque
//! plateforme : url + signature minisign de l'installeur). Une mise à jour n'est acceptée que si les DEUX tiennent : un
//! ordinateur quantique qui casserait Ed25519 ne peut pas forger de mise à jour (il changerait la signature minisign du
//! manifeste, donc invaliderait la signature ML-DSA). Signature faite en CI (scripts/sign-update-pq.mjs).
use base64::Engine;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use serde_json::Value;

/// Clé publique ML-DSA-65 de cette appli (base64). La clé privée est le secret CI `UPDATE_SIGNING_KEY_PQ`.
const PUBLIC_KEY_B64: &str = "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";
/// Séparation de domaine : une signature d'une autre appli ou d'un autre usage ne passe pas.
const DOMAIN: &str = "forge update pq1|secuscan\n";

/// Message canonique signé : identique à scripts/sign-update-pq.mjs.
pub fn canonical_message(manifest: &Value) -> Option<String> {
    let version = manifest.get("version")?.as_str()?;
    let mut lines: Vec<String> = Vec::new();
    for (platform, entry) in manifest.get("platforms")?.as_object()? {
        lines.push(format!("{platform}|{}|{}", entry.get("url")?.as_str()?, entry.get("signature")?.as_str()?));
    }
    if lines.is_empty() {
        return None;
    }
    lines.sort();
    Some(format!("{DOMAIN}version:{version}\n{}\n", lines.join("\n")))
}

fn verify_with(public_key_b64: &str, message: &[u8], signature_b64: &str) -> Result<(), String> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let pk_bytes: [u8; ml_dsa_65::PK_LEN] = b64
        .decode(public_key_b64.trim())
        .map_err(|_| "clé publique post-quantique illisible".to_string())?
        .try_into()
        .map_err(|_| "clé publique post-quantique de mauvaise taille".to_string())?;
    let sig: [u8; ml_dsa_65::SIG_LEN] = b64
        .decode(signature_b64.trim())
        .map_err(|_| "signature post-quantique illisible".to_string())?
        .try_into()
        .map_err(|_| "signature post-quantique de mauvaise taille".to_string())?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).map_err(|_| "clé publique post-quantique invalide".to_string())?;
    if pk.verify(message, &sig, &[]) { Ok(()) } else { Err("signature post-quantique invalide".to_string()) }
}

/// Vérifie le manifeste de mise à jour (tel que le plugin l'a reçu : `update.rawJson`) avec la clé embarquée.
pub fn verify_manifest(manifest: &Value) -> Result<(), String> {
    verify_manifest_with(PUBLIC_KEY_B64, manifest)
}

fn verify_manifest_with(public_key_b64: &str, manifest: &Value) -> Result<(), String> {
    let sig = manifest.get("pq_signature").and_then(Value::as_str).ok_or("signature post-quantique absente : mise à jour refusée")?;
    let message = canonical_message(manifest).ok_or("manifeste de mise à jour incomplet")?;
    verify_with(public_key_b64, message.as_bytes(), sig)
}

/// Vérifie un fichier isolé (ex. exe portable) : la signature couvre `DOMAIN + nom + SHA-256` (hex minuscule).
#[allow(dead_code)] // utilisée seulement par les applis qui ont un exécutable portable
pub fn verify_file(name: &str, sha256_hex: &str, signature_b64: &str) -> Result<(), String> {
    let message = format!("{DOMAIN}file:{name}\nsha256:{}\n", sha256_hex.to_ascii_lowercase());
    verify_with(PUBLIC_KEY_B64, message.as_bytes(), signature_b64)
}

/// Commande Tauri : à appeler depuis le front AVANT de proposer ou de télécharger la mise à jour.
#[tauri::command]
pub fn update_verify_pq(raw: Value) -> Result<(), String> {
    verify_manifest(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::traits::Signer;
    use serde_json::json;

    fn signed(manifest: &mut Value) -> String {
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let msg = canonical_message(manifest).unwrap();
        let sig = sk.try_sign(msg.as_bytes(), &[]).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        manifest["pq_signature"] = json!(b64.encode(sig));
        b64.encode(pk.into_bytes())
    }

    fn sample() -> Value {
        json!({ "version": "1.2.3", "notes": "x", "platforms": {
            "windows-x86_64": { "url": "https://example.test/a.exe", "signature": "SIGA" },
            "linux-x86_64": { "url": "https://example.test/a.AppImage", "signature": "SIGB" } } })
    }

    #[test]
    fn accepts_a_signed_manifest_and_ignores_extra_fields() {
        let mut m = sample();
        let pk = signed(&mut m);
        m["notes"] = json!("changed notes are not covered");
        assert!(verify_manifest_with(&pk, &m).is_ok());
    }

    #[test]
    fn refuses_tampering() {
        let mut m = sample();
        let pk = signed(&mut m);
        for edit in [
            |v: &mut Value| v["version"] = json!("9.9.9"),
            |v: &mut Value| v["platforms"]["windows-x86_64"]["url"] = json!("https://evil.test/a.exe"),
            |v: &mut Value| v["platforms"]["windows-x86_64"]["signature"] = json!("EVIL"),
            |v: &mut Value| { v["platforms"]["mac"] = json!({"url": "u", "signature": "s"}); },
        ] {
            let mut t = m.clone();
            edit(&mut t);
            assert!(verify_manifest_with(&pk, &t).is_err());
        }
    }

    #[test]
    fn refuses_missing_wrong_or_garbage_signature() {
        let mut m = sample();
        let pk = signed(&mut m);
        let mut none = m.clone();
        none.as_object_mut().unwrap().remove("pq_signature");
        assert!(verify_manifest_with(&pk, &none).is_err());
        let mut junk = m.clone();
        junk["pq_signature"] = json!("not base64 !!");
        assert!(verify_manifest_with(&pk, &junk).is_err());
        let mut other = sample();
        let other_pk = signed(&mut other);
        assert!(verify_manifest_with(&other_pk, &m).is_err(), "signature d'une autre clé");
    }

    #[test]
    fn shipped_key_rejects_a_test_signature() {
        let mut m = sample();
        signed(&mut m);
        assert!(verify_manifest(&m).is_err());
    }
}
