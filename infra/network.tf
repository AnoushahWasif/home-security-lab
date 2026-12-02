data "aws_availability_zones" "available" {
  state = "available"
}

# Its own small VPC: nothing else of mine shares a network with the honeypot.
resource "aws_vpc" "lab" {
  cidr_block           = "10.42.0.0/24"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = var.name }
}

# The default security group allows all traffic between its members. Nothing uses it,
# and with no rules it can't be picked up by mistake.
resource "aws_default_security_group" "lab" {
  vpc_id = aws_vpc.lab.id
}

resource "aws_subnet" "public" {
  vpc_id            = aws_vpc.lab.id
  cidr_block        = "10.42.0.0/25"
  availability_zone = data.aws_availability_zones.available.names[0]
  # Only the honeypot gets a public IP, and it asks for one itself.
  map_public_ip_on_launch = false

  tags = { Name = "${var.name}-public" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id

  tags = { Name = var.name }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }

  tags = { Name = "${var.name}-public" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# Every connection to and from the VPC, accepted or rejected. This is the flow-level view
# that Cowrie's logs don't have, and the input a network model would need later.
resource "aws_flow_log" "lab" {
  vpc_id                   = aws_vpc.lab.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "${aws_s3_bucket.logs.arn}/flowlogs/"
  max_aggregation_interval = 600

  depends_on = [aws_s3_bucket_policy.logs]
}
