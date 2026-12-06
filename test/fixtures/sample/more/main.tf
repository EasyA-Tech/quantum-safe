resource "tls_private_key" "ca" {
  algorithm = "RSA" # expect: P2
}
resource "aws_kms_key" "k" {
  customer_master_key_spec = "RSA_4096" # expect: P2
}
resource "aws_vpn_connection" "office" {
  tunnel1_phase1_dh_group_numbers = [20, 21] # expect: P1
  tunnel1_inside_cidr             = "169.254.10.0/30" # expect: none
}
