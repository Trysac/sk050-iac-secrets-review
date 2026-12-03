data "vault_kv_secret_v2" "tls" {
  mount = "secret"
  name  = "tls/app"
}
