output "log_bucket" {
  description = "Where Cowrie and flow logs land. honeylab pull reads from here."
  value       = aws_s3_bucket.logs.id
}

output "instance_id" {
  description = "The honeypot instance."
  value       = aws_instance.honeypot.id
}

output "public_ip" {
  description = "The honeypot's address. Attackers will find it without being told."
  value       = aws_instance.honeypot.public_ip
}

output "admin_session" {
  description = "Shell on the real host, through SSM (needs the Session Manager plugin)."
  value       = "aws ssm start-session --region ${var.region} --target ${aws_instance.honeypot.id}"
}
