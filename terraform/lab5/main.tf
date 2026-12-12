############################################################
# CYB 319 Lab 05 - Co-note EKS cluster (CNAPP environment)
# Separate state from Lab 04: `terraform destroy` here removes
# only Lab 05 resources. Reuses conote-vpc from Lab 04.
############################################################
terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40" }
  }
}

provider "aws" {
  region = "eu-west-1"
  default_tags {
    tags = { Project = "co-note", Lab = "lab5", ManagedBy = "terraform" }
  }
}

variable "admin_cidr" {
  description = "Your public IP as x.x.x.x/32 - only address allowed to reach the EKS API"
  type        = string
}

locals {
  cluster_name = "conote-eks"
  eks_subnets = {
    a = { cidr = "10.20.20.0/24", az = "eu-west-1a" }
    b = { cidr = "10.20.21.0/24", az = "eu-west-1b" }
  }
}

data "aws_vpc" "conote" { id = "vpc-0fc49d91d5b4e2277" }

data "aws_route_table" "public" {
  vpc_id = data.aws_vpc.conote.id
  filter {
    name   = "tag:Name"
    values = ["conote-public-rt"]
  }
}

# ---------- Application (container) tier: 2 AZs ----------
resource "aws_subnet" "eks" {
  for_each                = local.eks_subnets
  vpc_id                  = data.aws_vpc.conote.id
  cidr_block              = each.value.cidr
  availability_zone       = each.value.az
  map_public_ip_on_launch = true # no NAT gateway in the lab: nodes need egress for image pulls
  tags = {
    Name                                          = "conote-eks-${each.key}"
    Tier                                          = "application"
    "kubernetes.io/cluster/${local.cluster_name}" = "shared"
  }
}

resource "aws_route_table_association" "eks" {
  for_each       = aws_subnet.eks
  subnet_id      = each.value.id
  route_table_id = data.aws_route_table.public.id
}

# ---------- Control-plane logs (audit = Kubernetes audit log for the SIEM) ----------
resource "aws_cloudwatch_log_group" "eks" {
  name              = "/aws/eks/${local.cluster_name}/cluster"
  retention_in_days = 365 # M1 fix (was 30)
  kms_key_id        = data.aws_kms_alias.monitoring.target_key_arn # M1 fix: encrypted
}

# ---------- IAM: cluster role ----------
resource "aws_iam_role" "cluster" {
  name = "conote-eks-cluster-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "eks.amazonaws.com" }
      Action    = ["sts:AssumeRole", "sts:TagSession"]
    }]
  })
}

resource "aws_iam_role_policy_attachment" "cluster" {
  role       = aws_iam_role.cluster.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
}

# ---------- EKS cluster ----------
resource "aws_eks_cluster" "conote" {
  name     = local.cluster_name
  role_arn = aws_iam_role.cluster.arn

  enabled_cluster_log_types = ["api", "audit", "authenticator"]

  access_config {
    authentication_mode                         = "API"
    bootstrap_cluster_creator_admin_permissions = true
  }

  vpc_config {
    subnet_ids              = [for s in aws_subnet.eks : s.id]
    endpoint_private_access = true  # nodes reach the API privately
    endpoint_public_access  = true
    public_access_cidrs     = [var.admin_cidr] # kubectl only from your laptop
  }

  depends_on = [
    aws_iam_role_policy_attachment.cluster,
    aws_cloudwatch_log_group.eks,
  ]
}

# ---------- IAM: node role (least privilege for worker nodes) ----------
resource "aws_iam_role" "node" {
  name = "conote-eks-node-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "node" {
  for_each = toset([
    "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
    "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
    "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
    "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore", # M1 fix: nodes managed by SSM
  ])
  role       = aws_iam_role.node.name
  policy_arn = each.value
}

resource "aws_eks_node_group" "conote" {
  cluster_name    = aws_eks_cluster.conote.name
  node_group_name = "conote-nodes"
  node_role_arn   = aws_iam_role.node.arn
  subnet_ids      = [for s in aws_subnet.eks : s.id]
  instance_types  = ["m7i-flex.large"] # Free-plan eligible (t3.medium is not)

  scaling_config {
    desired_size = 2
    min_size     = 2
    max_size     = 2
  }

  update_config { max_unavailable = 1 }

  labels = { workload = "conote" }

  depends_on = [aws_iam_role_policy_attachment.node]
}

# ---------- Container registry for the Co-note image ----------
resource "aws_ecr_repository" "conote_app" {
  name                 = "conote/app"
  image_tag_mutability = "IMMUTABLE" # Milestone 1 fix: tags cannot be overwritten
  force_delete         = true
  image_scanning_configuration { scan_on_push = true }
}

output "cluster_name" { value = aws_eks_cluster.conote.name }
output "cluster_endpoint" { value = aws_eks_cluster.conote.endpoint }
output "ecr_repository_url" { value = aws_ecr_repository.conote_app.repository_url }
output "eks_subnets" { value = { for k, s in aws_subnet.eks : k => s.id } }
