variable "db_password" {
  type        = string
  description = "Database password injected at runtime"
  sensitive   = true
}
