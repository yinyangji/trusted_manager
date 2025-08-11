
use vaultrs::transit;
use rand::Rng; //generate dek
use vaultrs::client::{Client, VaultClient, VaultClientSettingsBuilder};
use base64::engine::Engine;


const MOUNT_POINT: &str = "transit";
const KEY_NAME: &str = "dek_wrapped_key";

const VAULT_AGENT_ADDR: &str = "http://127.0.0.1:8100";

#[tokio::main]

async fn main() -> Result<(), Box<dyn std::error::Error>> {
    //generate dek
    let dek = generate_dek().await?;
    println!("DEK: {}", dek);
    
    // Create a client
    let client = VaultClient::new(
        VaultClientSettingsBuilder::default()
            .address(VAULT_AGENT_ADDR)
            .build()
            .unwrap()
    ).unwrap();




    //encrypt data
    let ciphertext = encrypt_data(&client, &dek).await?;

    println!("Ciphertext: {}", ciphertext);

    let plaintext = decrypt_data(&client, &ciphertext).await?;
    assert_eq!(plaintext, dek);
    println!("Plaintext: {}", plaintext);
    
    Ok(())

}

async fn generate_dek() -> Result<String, Box<dyn std::error::Error>> {
    //random generate dek
    let mut rng = rand::rng();
    let dek = rng.random::<[u8; 32]>();

    let dek_base64 = base64::engine::general_purpose::STANDARD.encode(dek);

    Ok(dek_base64)
}


async fn encrypt_data(client: &impl Client, plaintext: &str) -> Result<String, Box<dyn std::error::Error>> {
    // 加密数据（DEK 由 Transit 自动管理）
    let res = transit::data::encrypt(
        client,
        MOUNT_POINT,
        KEY_NAME,
        plaintext,
        None,  // 可选上下文（如 key_version）
    ).await?;



    println!("密文: {:?}", res);
    //encrypt with base64
    Ok(res.ciphertext)
}


async fn decrypt_data(client: &impl Client, ciphertext_base64: &str) -> Result<String, Box<dyn std::error::Error>> {
    
    let res = transit::data::decrypt(
        client,
        MOUNT_POINT,
        KEY_NAME,
        ciphertext_base64, // 解码 base64 密文
        None,
    ).await?;
    Ok(res.plaintext)  // 返回明文字节流
}


