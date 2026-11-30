# Latest Amazon Linux 2023 for ARM at the time of apply. Ignored afterwards (below), so a new
# AMI release doesn't replace a running honeypot mid-collection.
data "aws_ssm_parameter" "al2023_arm64" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

resource "aws_security_group" "honeypot" {
  name        = "${var.name}-honeypot"
  description = "Cowrie: SSH and Telnet in from anywhere, web out only"
  vpc_id      = aws_vpc.lab.id
}

resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.honeypot.id
  description       = "SSH to Cowrie. The point of a honeypot is to be reachable"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "telnet" {
  security_group_id = aws_security_group.honeypot.id
  description       = "Telnet to Cowrie: IoT botnets still scan for it"
  ip_protocol       = "tcp"
  from_port         = 23
  to_port           = 23
  cidr_ipv4         = "0.0.0.0/0"
}

# Out: only HTTP and HTTPS. Cowrie's fake wget/curl fetch attackers' files over these,
# and the box needs them for SSM, S3 and package updates. Nothing else leaves, so even an
# escape from Cowrie can't SSH-scan or brute-force anyone. DNS needs no rule: security
# groups don't filter traffic to the VPC's own resolver, and other DNS servers stay blocked.
resource "aws_vpc_security_group_egress_rule" "http" {
  security_group_id = aws_security_group.honeypot.id
  description       = "HTTP out: Cowrie fetches and package repositories"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.honeypot.id
  description       = "HTTPS out: SSM, S3, image pulls and Cowrie fetches"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}

data "aws_iam_policy_document" "assume_ec2" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "honeypot" {
  name               = "${var.name}-honeypot"
  assume_role_policy = data.aws_iam_policy_document.assume_ec2.json
}

# Session Manager is the only way in for me: no SSH keys, no admin port.
resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.honeypot.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# Write-only, one prefix. A compromised box can add log files but can't read, list,
# overwrite history (versioning) or delete anything.
data "aws_iam_policy_document" "ship_logs" {
  statement {
    sid       = "PutCowrieLogs"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.logs.arn}/cowrie/*"]
  }
}

resource "aws_iam_role_policy" "ship_logs" {
  name   = "ship-logs"
  role   = aws_iam_role.honeypot.id
  policy = data.aws_iam_policy_document.ship_logs.json
}

resource "aws_iam_instance_profile" "honeypot" {
  name = "${var.name}-honeypot"
  role = aws_iam_role.honeypot.name
}

resource "aws_instance" "honeypot" {
  ami                         = data.aws_ssm_parameter.al2023_arm64.value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.honeypot.id]
  iam_instance_profile        = aws_iam_instance_profile.honeypot.name
  associate_public_ip_address = true

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    bucket       = aws_s3_bucket.logs.id
    cowrie_image = var.cowrie_image
    hostname     = var.honeypot_hostname
  })
  # A changed boot script means a rebuilt box, never a hand-patched one.
  user_data_replace_on_change = true

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
    # 1 hop: the host can read its role credentials, a container on the Docker bridge can't.
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  # t4g defaults to unlimited credits, which bills extra when the CPU stays busy.
  credit_specification {
    cpu_credits = "standard"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 8
    encrypted             = true
    delete_on_termination = true
  }

  tags = { Name = "${var.name}-honeypot" }

  lifecycle {
    ignore_changes = [ami]
  }
}
