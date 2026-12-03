resource "aws_db_instance" "default" {
  allocated_storage = 20
  engine            = "postgres"
  username          = "admin"
  password          = var.db_password
}
