# Email when the honeypot stops answering, and when the account's spend runs ahead.

resource "aws_sns_topic" "alerts" {
  name = "${var.name}-alerts"
  # Not encrypted with a KMS key on purpose. CloudWatch alarms can't publish to a topic
  # under the AWS-managed alias/aws/sns key (its policy can't be changed to let them), so
  # the status alarm would fail silently. A customer key would cost ~10% of the budget to
  # protect a message that holds only an alarm name and an instance ID.
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_metric_alarm" "status_check" {
  alarm_name          = "${var.name}-honeypot-status-check"
  alarm_description   = "The honeypot failed its EC2 status checks for 10 minutes. It's a sensor: rebuild it with terraform apply -replace."
  namespace           = "AWS/EC2"
  metric_name         = "StatusCheckFailed"
  dimensions          = { InstanceId = aws_instance.honeypot.id }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 2
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
}

# Whole-account budget, so it also catches anything outside this lab.
resource "aws_budgets_budget" "monthly" {
  name         = "${var.name}-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.alert_email]
  }
}
