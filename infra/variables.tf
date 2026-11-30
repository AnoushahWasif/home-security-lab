variable "region" {
  description = "AWS region for everything. Attackers find any public IP, so the cheapest region is fine."
  type        = string
  default     = "us-east-1"
}

variable "name" {
  description = "Prefix for resource names."
  type        = string
  default     = "honeylab"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,20}$", var.name))
    error_message = "name must be 3-21 lower-case letters, digits or hyphens, starting with a letter."
  }
}

variable "alert_email" {
  description = "Gets the budget and instance alarms. Each SNS subscription must be confirmed from the email."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be an email address."
  }
}

variable "monthly_budget_usd" {
  description = "Budget alarm for the whole account: emails at 80% of actual spend and 100% of forecast."
  type        = number
  default     = 10
}

variable "instance_type" {
  description = "Graviton (ARM) burstable instance. Cowrie needs well under 1 GB of memory."
  type        = string
  default     = "t4g.micro"

  validation {
    condition     = can(regex("^t4g\\.(nano|micro|small)$", var.instance_type))
    error_message = "instance_type must be t4g.nano, t4g.micro or t4g.small (ARM, matches the AMI)."
  }
}

variable "cowrie_image" {
  description = "Cowrie image, pinned by digest so a re-pushed tag can't change what runs. 3.1.8, pushed 23 Nov 2026."
  type        = string
  default     = "cowrie/cowrie:3.1.8@sha256:115ed9b682dce64a112d6185dcd64c94969599e5b63f13c3e85927a9b2f0292f"

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.cowrie_image))
    error_message = "cowrie_image must be pinned by digest (…@sha256:<64 hex>)."
  }
}

variable "honeypot_hostname" {
  description = "Hostname the fake shell shows. Cowrie's default (svr04) is a well-known giveaway."
  type        = string
  default     = "web-prod-02"

  # It's pasted into the boot script, so only hostname characters get through.
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,30}$", var.honeypot_hostname))
    error_message = "honeypot_hostname must be 1-31 lower-case letters, digits or hyphens."
  }
}

variable "log_retention_days" {
  description = "Days before logs (and old versions of them) are deleted from the bucket."
  type        = number
  default     = 90

  validation {
    condition     = var.log_retention_days >= 7 && var.log_retention_days <= 365
    error_message = "log_retention_days must be between 7 and 365."
  }
}
