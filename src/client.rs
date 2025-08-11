use openssl::rsa::Rsa;
use openssl::pkey::PKey;
use reqwest;
use serde::{Deserialize, Serialize};
use std::error::Error;

#[derive(Deserialize)]
struct PublicKeyResponse {
    public_key: String,
}

#[derive(Serialize)]
struct EncryptedDekRequest {
    encrypted_dek: String,
}

#[derive(Deserialize)]
struct EncryptedDekResponse {
    sealed_dek: String,
}

const SERVER_ADDR: &str = "http://127.0.0.1:3030";

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // 生成 DEK
    let dek = generate_dek();
    println!("生成的 DEK: {}", dek);

    // 从服务器获取公钥
    let public_key_pem = fetch_public_key().await?;
    let public_key = PKey::public_key_from_pem(&base64::engine::general_purpose::STANDARD.decode(&public_key_pem)?)?;
    
    // 使用公钥加密 DEK
    let encrypted_dek = encrypt_dek_with_public_key(&dek, &public_key)?;
    println!("使用公钥加密 DEK");

    // 将加密的 DEK 发送到服务器
    let sealed_dek = send_dek_to_server(&encrypted_dek).await?;
    println!("服务器返回的密封 DEK: {}", sealed_dek);

    Ok(())
}

fn generate_dek() -> String {
    use rand::Rng;
    let mut rng = rand::rng();
    let dek = rng.random::<[u8; 32]>();
    base64::engine::general_purpose::STANDARD.encode(dek)
}

async fn fetch_public_key() -> Result<String, Box<dyn Error>> {
    let url = format!("{}/public_key", SERVER_ADDR);
    let resp = reqwest::get(&url).await?;
    let public_key_response: PublicKeyResponse = resp.json().await?;
    Ok(public_key_response.public_key)
}

fn encrypt_dek_with_public_key(dek: &str, public_key: &PKey<openssl::pkey::Public>) -> Result<String, Box<dyn Error>> {
    let mut encrypted = vec![0; public_key.rsa()?.size() as usize];
    let len = public_key.rsa()?.public_encrypt(
        dek.as_bytes(), 
        &mut encrypted, 
        openssl::rsa::Padding::PKCS1
    )?;
    
    encrypted.truncate(len);
    Ok(base64::engine::general_purpose::STANDARD.encode(&encrypted))
}

async fn send_dek_to_server(encrypted_dek: &str) -> Result<String, Box<dyn Error>> {
    let url = format!("{}/seal_dek", SERVER_ADDR);
    let client = reqwest::Client::new();
    
    let request = EncryptedDekRequest {
        encrypted_dek: encrypted_dek.to_string(),
    };

    let resp = client
        .post(&url)
        .json(&request)
        .send()
        .await?;

    let response: EncryptedDekResponse = resp.json().await?;
    Ok(response.sealed_dek)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_dek() {
        let dek1 = generate_dek();
        let dek2 = generate_dek();
        
        // 两次生成的 DEK 应该不同
        assert_ne!(dek1, dek2);
        
        // 验证是有效的 base64 字符串
        let decoded = base64::engine::general_purpose::STANDARD.decode(&dek1);
        assert!(decoded.is_ok());
    }

    #[test]
    fn test_encrypt_dek_with_public_key() {
        // 生成测试用的 RSA 密钥对
        let rsa = Rsa::generate(2048).unwrap();
        let private_key = PKey::from_rsa(rsa.clone()).unwrap();
        let public_key = PKey::from_rsa(rsa).unwrap();
        
        let dek = "test_dek_string";
        
        // 使用公钥加密 DEK
        let encrypted_dek_result = encrypt_dek_with_public_key(dek, &public_key);
        assert!(encrypted_dek_result.is_ok());
        
        let encrypted_dek = encrypted_dek_result.unwrap();
        
        // 验证是有效的 base64 字符串
        let decoded = base64::engine::general_purpose::STANDARD.decode(&encrypted_dek);
        assert!(decoded.is_ok());
    }

    #[tokio::test]
    async fn test_encrypt_decrypt_roundtrip() {
        // 生成测试用的 RSA 密钥对
        let rsa = Rsa::generate(2048).unwrap();
        let private_key = PKey::from_rsa(rsa.clone()).unwrap();
        let public_key = PKey::from_rsa(rsa).unwrap();
        
        let original_dek = "test_dek_for_roundtrip";
        
        // 使用公钥加密
        let encrypted_dek = encrypt_dek_with_public_key(original_dek, &public_key).unwrap();
        let encrypted_bytes = base64::engine::general_purpose::STANDARD
            .decode(&encrypted_dek)
            .unwrap();
        
        // 使用私钥解密
        let mut decrypted = vec![0; private_key.rsa().unwrap().size() as usize];
        let len = private_key.rsa().unwrap()
            .private_decrypt(&encrypted_bytes, &mut decrypted, openssl::rsa::Padding::PKCS1)
            .unwrap();
        decrypted.truncate(len);
        
        let decrypted_str = String::from_utf8(decrypted).unwrap();
        assert_eq!(original_dek, decrypted_str);
    }
}