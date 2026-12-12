# =============================================================================
# LAB 04 - MILESTONES 3, 4 & 5:
#   - Multi-AZ Public Subnets (ALB + App) & Isolated Private DB Subnets (RDS)
#   - Tiered Security Groups (ALB -> App -> PostgreSQL DB; zero public DB/SSH)
#   - AWS WAFv2 (OWASP Managed Rules, Rate Limit, CloudWatch Logs)
# =============================================================================

# --- MILESTONE 3: Subnets & Private Route Table ---
resource "aws_subnet" "public_b" {
  vpc_id                  = aws_vpc.conote.id
  cidr_block              = "10.20.2.0/24"
  availability_zone       = data.aws_availability_zones.available.names[1]
  map_public_ip_on_launch = false
  tags                    = { Name = "conote-public-b", Tier = "public" }
}

resource "aws_route_table_association" "public_b" {
  subnet_id      = aws_subnet.public_b.id
  route_table_id = aws_route_table.public.id
}

resource "aws_subnet" "private_db_a" {
  vpc_id                  = aws_vpc.conote.id
  cidr_block              = "10.20.10.0/24"
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = false
  tags                    = { Name = "conote-private-db-a", Tier = "private-db" }
}

resource "aws_subnet" "private_db_b" {
  vpc_id                  = aws_vpc.conote.id
  cidr_block              = "10.20.11.0/24"
  availability_zone       = data.aws_availability_zones.available.names[1]
  map_public_ip_on_launch = false
  tags                    = { Name = "conote-private-db-b", Tier = "private-db" }
}

# Isolated Private Route Table: NO Internet Gateway route
resource "aws_route_table" "private_db" {
  vpc_id = aws_vpc.conote.id
  tags   = { Name = "conote-private-db-rt" }
}

resource "aws_route_table_association" "private_db_a" {
  subnet_id      = aws_subnet.private_db_a.id
  route_table_id = aws_route_table.private_db.id
}

resource "aws_route_table_association" "private_db_b" {
  subnet_id      = aws_subnet.private_db_b.id
  route_table_id = aws_route_table.private_db.id
}

# --- MILESTONE 4: Tiered Security Groups (SG-to-SG Chaining) ---
resource "aws_security_group" "alb" {
  name        = "conote-alb-sg"
  description = "Entry point ALB: accepts HTTP from Internet (inspected by WAF)"
  vpc_id      = aws_vpc.conote.id
  tags        = { Name = "conote-alb-sg" }
}

resource "aws_vpc_security_group_ingress_rule" "alb_http" {
  security_group_id = aws_security_group.alb.id
  description       = "Allow HTTP from Internet to ALB/WAF"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_egress_rule" "alb_to_app" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Forward filtered HTTP traffic ONLY to App SG"
  referenced_security_group_id = aws_security_group.web.id
  ip_protocol                  = "tcp"
  from_port                    = 80
  to_port                      = 80
}

resource "aws_vpc_security_group_ingress_rule" "app_from_alb" {
  security_group_id            = aws_security_group.web.id
  description                  = "Allow HTTP only from Co-note ALB"
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = 80
  to_port                      = 80
}

resource "aws_security_group" "db" {
  name        = "conote-db-sg"
  description = "Isolated PostgreSQL DB: port 5432 ONLY from Co-note App SG"
  vpc_id      = aws_vpc.conote.id
  tags        = { Name = "conote-db-sg" }
}

resource "aws_vpc_security_group_ingress_rule" "db_from_app" {
  security_group_id            = aws_security_group.db.id
  description                  = "PostgreSQL 5432 strictly from App Security Group"
  referenced_security_group_id = aws_security_group.web.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_db_subnet_group" "conote" {
  name       = "conote-private-db-subnets"
  subnet_ids = [aws_subnet.private_db_a.id, aws_subnet.private_db_b.id]
  tags       = { Name = "conote-private-db-subnets" }
}

resource "aws_db_instance" "postgres" {
  identifier             = "conote-postgres-db"
  engine                 = "postgres"
  engine_version         = "16"
  instance_class         = "db.t3.micro"
  allocated_storage      = 20
  storage_encrypted      = true
  db_name                = "conotedb"
  username               = "conoteadmin"
  password               = var.db_password
  db_subnet_group_name   = aws_db_subnet_group.conote.name
  vpc_security_group_ids = [aws_security_group.db.id]
  publicly_accessible    = false
  skip_final_snapshot    = true
  tags                   = { Name = "conote-postgres-db" }
}

# --- MILESTONE 5: Application Load Balancer + AWS WAFv2 ---
resource "aws_lb" "conote" {
  name               = "conote-alb"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb.id]
  subnets            = [aws_subnet.public_a.id, aws_subnet.public_b.id]
  tags               = { Name = "conote-alb" }
}

resource "aws_lb_target_group" "app" {
  name     = "conote-app-tg"
  port     = 80
  protocol = "HTTP"
  vpc_id   = aws_vpc.conote.id
  health_check {
    path                = "/"
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }
}

resource "aws_lb_target_group_attachment" "app" {
  target_group_arn = aws_lb_target_group.app.arn
  target_id        = aws_instance.app.id
  port             = 80
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.conote.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

resource "aws_wafv2_web_acl" "conote" {
  name        = "conote-web-acl"
  description = "OWASP Top 10 Managed Rules + Rate Limiting for Co-note"
  scope       = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "RateLimitPerIP"
    priority = 1
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit              = 100
        aggregate_key_type = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "ConoteRateLimit"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesSQLiRuleSet"
    priority = 2
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "ConoteSQLiManaged"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 3
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "ConoteCommonManaged"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "ConoteWebACL"
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = aws_lb.conote.arn
  web_acl_arn  = aws_wafv2_web_acl.conote.arn
}

resource "aws_cloudwatch_log_group" "waf_logs" {
  kms_key_id        = aws_kms_key.monitoring.arn
  name              = "aws-waf-logs-conote"
  retention_in_days = 365
}

resource "aws_wafv2_web_acl_logging_configuration" "conote" {
  log_destination_configs = [aws_cloudwatch_log_group.waf_logs.arn]
  resource_arn            = aws_wafv2_web_acl.conote.arn
}

output "alb_dns_name" {
  value = "http://${aws_lb.conote.dns_name}"
}

output "db_private_endpoint" {
  value = aws_db_instance.postgres.endpoint
}
