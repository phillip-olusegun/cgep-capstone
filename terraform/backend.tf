# terraform/backend.tf
# Shared Terraform state: used by the laptop and the GitHub Actions pipeline.
terraform {
  backend "s3" {
    bucket       = "acme-health-tfstate-edff0a52"
    key          = "capstone/terraform.tfstate"
    region       = "us-east-2"
    encrypt      = true
    use_lockfile = true
  }
}