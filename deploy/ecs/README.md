# HoneyDew on Amazon ECS

Fargate is not a good fit: it has no host networking, cannot bind low ports
directly, and a load balancer in front rewrites the client address. Use
**ECS on EC2** with `networkMode: host`.

## Shape

- One ECS task per EC2 instance (`schedulingStrategy: DAEMON`).
- The task binds host ports directly; the instance security group controls
  inbound access.
- `/etc/honeydew` and `/var/lib/honeydew` are host volumes on the instance.
- No load balancer. No awsvpc network configuration for host mode.
- `NET_BIND_SERVICE` lets the non-root UID 10001 bind 22/80/53/445/...
- `readonlyRootFilesystem: true`; only the host data volume is writable.

## Build and push

```bash
aws ecr create-repository --repository-name honeydew --region ap-southeast-1
aws ecr get-login-password --region ap-southeast-1 \
  | docker login --username AWS --password-stdin 123456789012.dkr.ecr.ap-southeast-1.amazonaws.com
docker build -t honeydew:2.0.0 .
docker tag honeydew:2.0.0 123456789012.dkr.ecr.ap-southeast-1.amazonaws.com/honeydew:2.0.0
docker push 123456789012.dkr.ecr.ap-southeast-1.amazonaws.com/honeydew:2.0.0
```

Edit the account ID, region, image, and log group in
[`task-definition.json`](task-definition.json). Put the production JSON on each
instance:

```bash
sudo install -d -m 0750 /etc/honeydew /var/lib/honeydew
sudo install -m 0640 config/honeydew.production.json /etc/honeydew/honeydew.json
```

The task definition mounts the host paths; EC2 instances need the ECS-optimized
AMI or the ECS agent, and an instance profile with
`AmazonEC2ContainerServiceforEC2Role`.

## Register and run

```bash
aws ecs register-task-definition \
  --cli-input-json file://deploy/ecs/task-definition.json \
  --region ap-southeast-1

aws ecs create-cluster --cluster-name honeydew-canary --region ap-southeast-1

aws ecs create-service \
  --cli-input-json file://deploy/ecs/service.json \
  --region ap-southeast-1
```

## Network and safety

- Security group inbound: only the honeypot ports you intend to expose.
  Do **not** expose the instance's real SSH service on 22; use SSM Session
  Manager for administration.
- Egress: allow only your webhook/Syslog collector and package/image
  endpoints.
- Use a dedicated VPC/subnet or at least a dedicated security group.
- The audit trail lives on the instance at
  `/var/lib/honeydew/logs/audit`; ship it with CloudWatch Agent, Vector, or
  Fluent Bit. `awslogs` only captures stdout.
- Do not attach an IAM role with application permissions to the task.
- Do not use an ALB/NLB in front of this task.
