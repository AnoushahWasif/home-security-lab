# Deploying the honeypot

Every step, in order, with what it costs. Nothing here runs on its own: each command is
typed by hand, and `terraform apply` is the only step that starts spending money.

**Cost:** about $10.50 a month while running (t4g.micro ~$6.10, public IPv4 ~$3.65, disk
~$0.65, S3 pennies). The plan is 2 to 4 weeks, then destroy: about $5 to $10 in all.

## 1. Before you start (no cost)

1. **Deploy permissions.** The IAM user that runs Terraform needs the permissions in
   [`infra/deploy-policy.json`](../infra/deploy-policy.json) and no more. In the IAM console:
   Policies → Create policy → JSON, paste the file. The editor validates it (IAM Access
   Analyzer) as you paste; fix anything it flags as an error. Name it `honeylab-deploy` and
   attach it to the deploy user. It covers exactly this stack: names start `honeylab-`,
   EC2 changes only in us-east-1, the instance role can only be passed to EC2 and can
   only be given the `AmazonSSMManagedInstanceCore` managed policy.
2. **Tools on the laptop:** Terraform 1.16.x (the version CI checks with), the AWS CLI, and
   the Session Manager plugin for the AWS CLI.
3. **Your settings,** in `infra/terraform.tfvars` (git-ignored, because it holds your email):

   ```hcl
   alert_email = "you@example.com"   # budget and status alarms go here
   ```

   Everything else has a default: region us-east-1, `t4g.micro`, a $10 monthly budget,
   Cowrie 3.1.8 pinned by digest, 90-day log retention.
4. **Network table** for `honeylab sources` and the report: download
   `ip2asn-combined.tsv.gz` from https://iptoasn.com into `data/`.

## 2. Apply (starts the ~$10.50/month)

```bash
cd infra
terraform init
terraform plan -out=honeylab.tfplan     # read it: 28 to add, nothing to change or destroy
terraform apply honeylab.tfplan
```

The budget and alarm topic are created in the same apply as the instance. Then:

- **Confirm the email subscription.** AWS sends "AWS Notification - Subscription
  Confirmation" to `alert_email`. Until you click it, the status alarm can't email you.
  The budget emails don't need it.
- Note the outputs: `log_bucket`, `instance_id`, `admin_session`. `public_ip` is the
  honeypot's address; attackers find it on their own within hours, so there's no need
  to share it anywhere.

## 3. Check it's working (first hour)

Don't connect to the honeypot's port 22 from your own machine: your address would be in
the attack logs. Check from the inside, through Session Manager:

```bash
terraform output -raw admin_session | sh     # opens a shell on the host, no SSH involved
sudo docker ps                                 # cowrie: Up
sudo ss -lntp | grep -E ':(22|23) '            # docker-proxy on 22 and 23; no sshd
sudo tail -n 3 /var/lib/docker/volumes/cowrie-var/_data/log/cowrie/cowrie.json
systemctl list-timers honeylab-ship.timer      # next run within the hour
exit
```

After the first hourly run (up to 65 minutes, the timer has a 5-minute random delay):

```bash
cd ..
uv run honeylab pull --profile <your-profile>
uv run honeylab sessions data/
```

If `docker ps` shows nothing, read the boot log with
`sudo tail -n 50 /var/log/cloud-init-output.log`. The fix goes into
`infra/user_data.sh.tftpl` and a new apply replaces the box; nothing is patched by hand.

## 4. While it runs

- `honeylab pull` then `honeylab report data/ -o report/ --table data/ip2asn-combined.tsv.gz`
  whenever you want a fresh report. `report/` is git-ignored.
- The status alarm emails if the box stops answering for 10 minutes. It's a sensor, so the
  answer is `terraform apply -replace=aws_instance.honeypot`, not repair.
- The budget emails at 80% of $10 actual spend and at 100% forecast.

## 5. Destroy (stops the cost)

```bash
uv run honeylab pull --profile <your-profile>     # last copy of the logs first
cd infra
terraform destroy
```

`terraform destroy` removes everything except the log bucket: `force_destroy` is off on
purpose, so evidence can't be deleted by accident, and the destroy stops at the bucket
with "BucketNotEmpty". That's expected. The bucket costs pennies, and its objects expire
after 90 days. To remove it sooner, empty it in the S3 console (Empty, which also deletes
old versions) and run `terraform destroy` again.
