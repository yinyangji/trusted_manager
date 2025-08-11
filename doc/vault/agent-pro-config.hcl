exit_after_auth = false
pid_file = "./pidfile"

auto_auth {
  method {
    type = "approle"
    config = {
      role_id_file_path = "/home/cpy/minikube_test/vault/role_id"
      secret_id_file_path = "/home/cpy/minikube_test/vault/secret_id"
      remove_secret_id_file_after_reading = false
    }
  }

  sink {
    type = "file"
    config = {
      path = "/home/cpy/.vault-short-token"
    }
  }
}


listener "tcp" {
  address = "127.0.0.1:8100"
  tls_disable = true
}

vault {
  address = "http://127.0.0.1:8200"
}

#wrapped DEK密钥文件
#template {
#  source      = "/home/cpy/minikube_test/vault/templates/dek-encrypt.tmpl"
#  destination = "/home/cpy/minikube_test/vault/app/secrets/encrypted_dek.json"
#  perms       = 0400  # 仅所有者可读
#}

#unwrapped DEK密钥文件
#template {
#  source      = "/home/cpy/minikube_test/vault/templates/dek-decrypt.tmpl"
#  destination = "/home/cpy/minikube_test/vault/app/secrets/decrypted_dek.json"
#  perms       = 0400  # 仅所有者可读
#}

# 启用缓存提高性能
cache {
  use_auto_auth_token = true
}
