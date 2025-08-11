use vaultrs::transit;
use vaultrs::client::{Client, VaultClient, VaultClientSettingsBuilder};
use openssl::rsa::Rsa;
use openssl::pkey::PKey;
use openssl::sign::Verifier;
use openssl::hash::MessageDigest;
use serde::{Deserialize, Serialize};
use warp::Filter;
use std::sync::Arc;

const MOUNT_POINT: &str = "transit";
const KEY_NAME: &str = "dek_wrapped_key";
const VAULT_AGENT_ADDR: &str = "http://127.0.0.1:8100";

#[derive(Deserialize)]
struct EncryptedDekRequest {
    encrypted_dek: String,
}

#[derive(Serialize)]
struct EncryptedDekResponse {
    sealed_dek: String,
}

#[derive(Serialize)]
struct PublicKeyResponse {
    public_key: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 创建 Vault 客户端
    let client = VaultClient::new(
        VaultClientSettingsBuilder::default()
            .address(VAULT_AGENT_ADDR)
            .build()
            .unwrap()
    ).unwrap();

    // 生成 RSA 密钥对用于解密 DEK
    let rsa = Rsa::generate(2048)?;
    let private_key = PKey::from_rsa(rsa)?;
    let public_key_pem = private_key.rsa()?.public_key_to_pem()?;

    let shared_client = Arc::new(client);
    let shared_private_key = Arc::new(private_key);
    
    // 公钥端点 - 客户端获取公钥
    let public_key_route = warp::path("public_key")
        .map(move || {
            let public_key_str = base64::engine::general_purpose::STANDARD.encode(&public_key_pem);
            warp::reply::json(&PublicKeyResponse {
                public_key: public_key_str,
            })
        });

    // DEK 处理端点 - 接收加密的 DEK 并密封
    let dek_route = warp::path("seal_dek")
        .and(warp::post())
        .and(warp::body::json::<EncryptedDekRequest>())
        .and(with_vault_client(shared_client.clone()))
        .and(with_private_key(shared_private_key.clone()))
        .and_then(handle_dek);

    let routes = public_key_route.or(dek_route);
    
    println!("服务器启动在端口 3030");
    warp::serve(routes)
        .run(([127, 0, 0, 1], 3030))
        .await;

    Ok(())
}

fn with_vault_client(
    client: Arc<VaultClient>
) -> impl Filter<Extract = (Arc<VaultClient>,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || client.clone())
}

fn with_private_key(
    private_key: Arc<PKey<openssl::pkey::Private>>
) -> impl Filter<Extract = (Arc<PKey<openssl::pkey::Private>>,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || private_key.clone())
}

async fn handle_dek(
    req: EncryptedDekRequest,
    client: Arc<VaultClient>,
    private_key: Arc<PKey<openssl::pkey::Private>>
) -> Result<impl warp::Reply, warp::Rejection> {
    // 在子线程中处理 DEK
    let encrypted_dek_bytes = base64::engine::general_purpose::STANDARD
        .decode(&req.encrypted_dek)
        .map_err(|_| warp::reject::custom(DecryptionError))?;

    // 使用私钥解密 DEK
    let dek = private_key.rsa()
        .map_err(|_| warp::reject::custom(DecryptionError))?
        .private_decrypt(&encrypted_dek_bytes, openssl::rsa::Padding::PKCS1)
        .map_err(|_| warp::reject::custom(DecryptionError))?;

    let dek_str = String::from_utf8(dek)
        .map_err(|_| warp::reject::custom(DecryptionError))?;

    // 使用 Vault 加密 DEK
    let sealed_dek = encrypt_data(&*client, &dek_str)
        .await
        .map_err(|_| warp::reject::custom(VaultError))?;

    Ok(warp::reply::json(&EncryptedDekResponse {
        sealed_dek,
    }))
}

async fn encrypt_data(client: &impl Client, plaintext: &str) -> Result<String, Box<dyn std::error::Error>> {
    let res = transit::data::encrypt(
        client,
        MOUNT_POINT,
        KEY_NAME,
        plaintext,
        None,
    ).await?;

    Ok(res.ciphertext)
}

#[derive(Debug)]
struct DecryptionError;

impl warp::reject::Reject for DecryptionError {}

#[derive(Debug)]
struct VaultError;

impl warp::reject::Reject for VaultError {}

#[cfg(test)]
mod tests {
    use super::*;
    use warp::http::StatusCode;
    use openssl::rsa::Rsa;
    use openssl::pkey::PKey;

    #[tokio::test]
    async fn test_public_key_endpoint() {
        // 生成 RSA 密钥对
        let rsa = Rsa::generate(2048).unwrap();
        let private_key = PKey::from_rsa(rsa).unwrap();
        let public_key_pem = private_key.rsa().unwrap().public_key_to_pem().unwrap();

        let public_key_route = warp::path("public_key")
            .map(move || {
                let public_key_str = base64::engine::general_purpose::STANDARD.encode(&public_key_pem);
                warp::reply::json(&PublicKeyResponse {
                    public_key: public_key_str,
                })
            });

        let resp = warp::test::request()
            .path("/public_key")
            .reply(&public_key_route)
            .await;

        assert_eq!(resp.status(), StatusCode::OK);
        
        let body = resp.body();
        assert!(!body.is_empty());
    }

    #[tokio::test]
    async fn test_encrypt_dek_with_rsa() {
        // 生成 RSA 密钥对
        let rsa = Rsa::generate(2048).unwrap();
        let private_key = PKey::from_rsa(rsa.clone()).unwrap();
        let public_key = PKey::from_rsa(rsa).unwrap();

        // 模拟 DEK
        let dek = "test_dek_12345";

        // 使用公钥加密
        let mut encrypted = vec![0; public_key.rsa().unwrap().size() as usize];
        let len = public_key.rsa().unwrap()
            .public_encrypt(dek.as_bytes(), &mut encrypted, openssl::rsa::Padding::PKCS1)
            .unwrap();
        encrypted.truncate(len);

        // 使用私钥解密
        let mut decrypted = vec![0; private_key.rsa().unwrap().size() as usize];
        let len = private_key.rsa().unwrap()
            .private_decrypt(&encrypted, &mut decrypted, openssl::rsa::Padding::PKCS1)
            .unwrap();
        decrypted.truncate(len);
        
        let decrypted_str = String::from_utf8(decrypted).unwrap();
        assert_eq!(dek, decrypted_str);
    }

    #[tokio::test]
    async fn test_base64_encode_decode() {
        let original_data = "test_data";
        let encoded = base64::engine::general_purpose::STANDARD.encode(original_data);
        let decoded = base64::engine::general_purpose::STANDARD.decode(&encoded).unwrap();
        let decoded_str = String::from_utf8(decoded).unwrap();
        assert_eq!(original_data, decoded_str);
    }
}