# HoneyDew on Kubernetes

These manifests run HoneyDew as a **DaemonSet with host networking**, one pod
per node. That is intentional: a honeypot must see real peer addresses and
must not sit behind a Service load balancer, which would hide the source IP.

## What gets deployed

| Object | Purpose |
| --- | --- |
| `Namespace` | `honeydew`, Pod Security Admission privileged (hostNetwork/hostPath are required) |
| `ServiceAccount` | no API token mounted; HoneyDew does not need Kubernetes API access |
| `ConfigMap` | `honeydew.json`; default uses the safe development ports |
| `DaemonSet` | one pod per node, `hostNetwork: true` |
| `PodDisruptionBudget` | limits voluntary disruption |

The default ConfigMap uses high development ports (HTTP 8080, SSH 2222,
MySQL 13306, ...). This is safe on a shared cluster because it does not try to
take over the node's SSH daemon, DNS stub, or other standard ports.

## Apply

```bash
# build and publish the image first
docker build -t registry.example.com/honeydew:2.0.0 .
docker push registry.example.com/honeydew:2.0.0
# edit deploy/k8s/daemonset.yaml to use that image

kubectl apply -k deploy/k8s
kubectl -n honeydew rollout status daemonset/honeydew
kubectl -n honeydew get pods -o wide
kubectl -n honeydew logs -l app.kubernetes.io/name=honeydew --tail=50
```

Audit data is stored on each node at `/var/lib/honeydew/logs/audit`. Read it
from the node or ship it with a node-level collector (Fluent Bit, Vector,
Filebeat). `kubectl logs` only shows the console stream; the JSONL audit file
is the durable record.

## Dedicated-node production mode

Do not switch a shared cluster to standard ports. Node SSH (22), DNS (53), and
other daemons already own those ports. Use a dedicated node pool for the
honeypot, then replace the ConfigMap:

```bash
kubectl -n honeydew create configmap honeydew-config \
  --from-file=honeydew.json=config/honeydew.production.json \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n honeydew patch daemonset honeydew --type strategic \
  --patch-file deploy/k8s/daemonset-production.patch.yaml
kubectl -n honeydew rollout restart daemonset/honeydew
```

The patch adds `NET_BIND_SERVICE` and moves probes to port 80. The production
profile binds 22/80/53/445/... and therefore needs the
`NET_BIND_SERVICE` capability for the non-root container. Also update the
readiness/liveness probes from port 8080 to 80:

```yaml
securityContext:
  capabilities:
    drop: ["ALL"]
    add: ["NET_BIND_SERVICE"]
```

If your cluster policy rejects capability additions, keep the development
ports and publish only a selected subset through a host-level firewall or a
NodePort/NodePort-range mapping. Do not put an L7 load balancer in front of the
honeypot unless the loss of source IP is acceptable.

## Cluster choices

| Environment | Suitability | Notes |
| --- | --- | --- |
| Amazon EKS | Good | dedicate a managed node group, allow the honeypot ports in the node security group; hostPath logs per node |
| DigitalOcean Kubernetes (DOKS) | Good | dedicated node pool; use a DO Cloud Firewall on the node pool |
| kind / minikube / k3d | Demo only | host networking and low ports need extra configuration; dev ports are easier |
| Amazon ECS on EC2 (`networkMode: host`) | Possible | one task per EC2 instance; Fargate is not suitable for raw source addresses and privileged ports |
| Amazon ECS Fargate | Not recommended | no host networking, no low ports, load balancers rewrite the peer address |
| Shared multi-tenant cluster | Not recommended | the honeypot exposes many ports and records hostile traffic; isolate it |

## AWS EKS quick outline

```bash
eksctl create cluster --name honeydew-lab --region ap-southeast-1 \
  --nodes 1 --node-type t3.small
# after building/pushing the image and editing the DaemonSet image:
kubectl apply -k deploy/k8s
```

Open only the honeypot ports in the node security group. Do not attach an
instance role with broad permissions; HoneyDew needs no AWS API access.
Restrict egress to the webhook/Syslog destinations.

## Cleanup

```bash
kubectl delete -k deploy/k8s
```
