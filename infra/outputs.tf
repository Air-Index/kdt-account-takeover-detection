output "suricata_eip" {
  value = aws_eip.suricata.public_ip
}

output "mgmt_public_ip" {
  value = aws_instance.mgmt.public_ip
}

output "web_nacl_id" {
  value = aws_network_acl.web.id
}

output "suricata_eni" {
  value = aws_instance.suricata.primary_network_interface_id
}
