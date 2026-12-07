resource "tls_private_key" "a" {
  algorithm = "RSA"
  rsa_bits  = 4096
}
resource "tls_private_key" "b" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}
resource "aws_kms_key" "c" {
  key_usage                = "ENCRYPT_DECRYPT"
  customer_master_key_spec = "RSA_2048"
}
resource "aws_kms_key" "d" {
  key_spec = "ECC_NIST_P256"
  key_usage = "SIGN_VERIFY"
}
