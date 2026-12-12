# Lab 3 hardening: explicit rules on conote-vpc's default network ACL
# (replaces AWS's "allow all"; Security Groups stay the main per-tier control)
resource "aws_default_network_acl" "conote" {
  default_network_acl_id = aws_vpc.conote.default_network_acl_id

  ingress { # HTTP to the ALB
    protocol   = "tcp"
    rule_no    = 100
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 80
    to_port    = 80
  }
  ingress { # HTTPS to the ALB (future TLS listener)
    protocol   = "tcp"
    rule_no    = 110
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 443
    to_port    = 443
  }
  ingress { # tier-to-tier traffic inside the VPC (ALB->app, app->DB, DNS)
    protocol   = -1
    rule_no    = 120
    action     = "allow"
    cidr_block = "10.20.0.0/16"
    from_port  = 0
    to_port    = 0
  }
  ingress { # return traffic for outbound calls (SSM, updates), skipping 3389
    protocol   = "tcp"
    rule_no    = 130
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 1024
    to_port    = 3388
  }
  ingress {
    protocol   = "tcp"
    rule_no    = 140
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 3390
    to_port    = 65535
  }
  egress {
    protocol   = -1
    rule_no    = 100
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }

  tags = { Name = "conote-vpc-nacl" }

  lifecycle {
    ignore_changes = [subnet_ids]
  }
}
