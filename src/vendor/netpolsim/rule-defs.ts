import type { RuleDefinition } from './types.ts';

const REPO = 'https://github.com/borean-dev/netpolsim';

export const RULES: RuleDefinition[] = [
  {
    id: 'NP001',
    slug: 'np001-missing-default-deny-ingress',
    title: 'Namespace missing default-deny ingress NetworkPolicy',
    severity: 'high',
    category: 'Zero-trust baseline',
    summary: 'Every workload namespace needs a default-deny ingress policy that selects all pods, so newly deployed pods are isolated by default.',
    whyItMatters: 'Without a namespace-wide default-deny ingress policy, any pod not selected by a specific policy accepts ingress from every pod in the cluster and from external sources. New services silently inherit open ingress.',
    remediation: 'Create a NetworkPolicy in the namespace with podSelector: {}, policyTypes: [Ingress], and no allow rules (ingress: []). Then add narrow allowlist policies for the traffic you intend to permit.',
    fixExplanation: 'The selector {} selects every pod in the namespace. With Ingress in policyTypes and no ingress rules, Kubernetes denies all ingress to those pods until another policy explicitly allows it.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: payments
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
  namespace: payments
spec:
  template:
    metadata:
      labels:
        app: payments-api
        tier: backend
    spec:
      containers:
        - name: api
          image: example/payments-api:1.0
          ports:
            - containerPort: 8080
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: payments
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
  namespace: payments
spec:
  template:
    metadata:
      labels:
        app: payments-api
        tier: backend
    spec:
      containers:
        - name: api
          image: example/payments-api:1.0
          ports:
            - containerPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: payments
spec:
  podSelector: {}
  policyTypes:
    - Ingress
  ingress: []
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
  namespace: payments
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress: []
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-egress
  namespace: payments
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
`,
  },
  {
    id: 'NP002',
    slug: 'np002-missing-default-deny-egress',
    title: 'Namespace missing default-deny egress NetworkPolicy',
    severity: 'high',
    category: 'Zero-trust baseline',
    summary: 'A namespace without default-deny egress lets every pod reach the internet, cloud metadata, and every other namespace.',
    whyItMatters: 'Egress controls contain compromise and data exfiltration. If pods are not isolated for egress, a vulnerable frontend can speak directly to databases, internal admin APIs, or cloud instance metadata.',
    remediation: 'Add a default-deny egress NetworkPolicy (podSelector: {}, policyTypes: [Egress], egress: []) and then explicitly allow DNS plus required destinations.',
    fixExplanation: 'The default-deny egress policy isolates every pod for egress. The DNS policy re-opens only UDP/TCP 53 to kube-dns using a combined namespaceSelector and podSelector peer.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: checkout
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  namespace: checkout
spec:
  template:
    metadata:
      labels:
        app: checkout-api
    spec:
      containers:
        - name: api
          image: example/checkout:1.0
          ports:
            - containerPort: 8080
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: checkout
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  namespace: checkout
spec:
  template:
    metadata:
      labels:
        app: checkout-api
    spec:
      containers:
        - name: api
          image: example/checkout:1.0
          ports:
            - containerPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
  namespace: checkout
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress: []
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-egress
  namespace: checkout
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: checkout
spec:
  podSelector: {}
  policyTypes:
    - Ingress
  ingress: []
`,
  },
  {
    id: 'NP003',
    slug: 'np003-allow-all-ingress-rule',
    title: 'Allow-all ingress rule (ingress: [{}])',
    severity: 'high',
    category: 'Allow-all rules',
    summary: 'An empty ingress rule has no from peers and no ports, so it allows every source to every port on selected pods.',
    whyItMatters: 'A lonely ingress: [{}] rule is a common placeholder that silently disables isolation. It opens all TCP, UDP, and SCTP ports to the whole cluster and external network.',
    remediation: 'Delete the empty rule and replace it with explicit from peers and ports. Keep a separate default-deny ingress policy in place.',
    fixExplanation: 'The replacement rule names a specific source pod selector and a single TCP port, eliminating the all-sources/all-ports match.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: web
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: web
spec:
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: example/web:1.0
          ports:
            - containerPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all-ingress
  namespace: web
spec:
  podSelector: {}
  policyTypes:
    - Ingress
  ingress:
    - {}
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: edge
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: edge
spec:
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: example/web:1.0
          ports:
            - containerPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: gateway
  namespace: edge
spec:
  template:
    metadata:
      labels:
        app: gateway
    spec:
      containers:
        - name: gateway
          image: example/gateway:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-gateway-to-web
  namespace: edge
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: gateway
      ports:
        - protocol: TCP
          port: 8080
`,
  },
  {
    id: 'NP004',
    slug: 'np004-allow-all-egress-rule',
    title: 'Allow-all egress rule (egress: [{}])',
    severity: 'high',
    category: 'Allow-all rules',
    summary: 'An empty egress rule allows selected pods to send traffic to every destination on every port, including cloud metadata and the public internet.',
    whyItMatters: 'An empty egress rule defeats egress isolation and turns any pod compromise into unrestricted outbound access and data exfiltration.',
    remediation: 'Replace egress: [{}] with explicit to peers and ports, and keep allow-dns plus required service allowlists only.',
    fixExplanation: 'The replacement egress rule targets one namespace and one port. Combine namespaceSelector and podSelector in one peer when you need both conditions.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: worker
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: worker
spec:
  template:
    metadata:
      labels:
        app: worker
    spec:
      containers:
        - name: worker
          image: example/worker:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all-egress
  namespace: worker
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - {}
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: worker
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: worker
spec:
  template:
    metadata:
      labels:
        app: worker
    spec:
      containers:
        - name: worker
          image: example/worker:1.0
---
apiVersion: v1
kind: Namespace
metadata:
  name: queue
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: broker
  namespace: queue
spec:
  template:
    metadata:
      labels:
        app: broker
    spec:
      containers:
        - name: broker
          image: example/broker:1.0
          ports:
            - containerPort: 5672
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-broker-egress
  namespace: worker
spec:
  podSelector:
    matchLabels:
      app: worker
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: queue
          podSelector:
            matchLabels:
              app: broker
      ports:
        - protocol: TCP
          port: 5672
`,
  },
  {
    id: 'NP005',
    slug: 'np005-empty-peer-selector',
    title: 'Empty from/to peer selector matches everything',
    severity: 'high',
    category: 'Allow-all rules',
    summary: 'A peer entry written as {} in from or to matches every pod in every namespace.',
    whyItMatters: 'from: [{}] or to: [{}] looks like a harmless placeholder but is equivalent to allowing all sources or all destinations. It is easy to miss during review next to a ports list.',
    remediation: 'Replace the empty peer with a specific podSelector, namespaceSelector, ipBlock, or a properly combined selector.',
    fixExplanation: 'The empty peer is replaced by one peer with both namespaceSelector and podSelector. Both conditions must match because they live in the same list item.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: api
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: api
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
          ports:
            - containerPort: 8443
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-ingress
  namespace: api
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Ingress
  ingress:
    - from:
        - {}
      ports:
        - protocol: TCP
          port: 8443
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: api
---
apiVersion: v1
kind: Namespace
metadata:
  name: gateway
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: api
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
          ports:
            - containerPort: 8443
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: gateway
  namespace: gateway
spec:
  template:
    metadata:
      labels:
        app: gateway
    spec:
      containers:
        - name: gateway
          image: example/gateway:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-ingress
  namespace: api
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: gateway
          podSelector:
            matchLabels:
              app: gateway
      ports:
        - protocol: TCP
          port: 8443
`,
  },
  {
    id: 'NP006',
    slug: 'np006-split-pod-namespace-selector',
    title: 'podSelector and namespaceSelector split into separate list items (OR instead of AND)',
    severity: 'high',
    category: 'Selector semantics',
    summary: 'Two peer list items: one with podSelector and one with namespaceSelector: are ORed by Kubernetes, not ANDed.',
    whyItMatters: 'Authors often split the two selectors across two dashes to mean "pods labeled frontend inside the frontend namespace". Kubernetes ORs list elements, so the namespace item permits every pod in that namespace and the pod item applies only to the policy namespace.',
    remediation: 'Put podSelector and namespaceSelector in the same peer list item (same indentation under one dash) so both must match.',
    fixExplanation: 'Both selectors are now in one peer object. The namespace must be frontend and the pod must carry app: frontend.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: frontend
---
apiVersion: v1
kind: Namespace
metadata:
  name: app
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
          ports:
            - containerPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: frontend
spec:
  template:
    metadata:
      labels:
        app: frontend
    spec:
      containers:
        - name: web
          image: example/web:1.0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: debug
  namespace: frontend
spec:
  template:
    metadata:
      labels:
        app: debug
    spec:
      containers:
        - name: debug
          image: example/debug:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-ingress
  namespace: app
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: frontend
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: frontend
      ports:
        - protocol: TCP
          port: 8080
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: frontend
---
apiVersion: v1
kind: Namespace
metadata:
  name: app
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
          ports:
            - containerPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: frontend
spec:
  template:
    metadata:
      labels:
        app: frontend
    spec:
      containers:
        - name: web
          image: example/web:1.0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: debug
  namespace: frontend
spec:
  template:
    metadata:
      labels:
        app: debug
    spec:
      containers:
        - name: debug
          image: example/debug:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-ingress
  namespace: app
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: frontend
          podSelector:
            matchLabels:
              app: frontend
      ports:
        - protocol: TCP
          port: 8080
`,
  },
  {
    id: 'NP007',
    slug: 'np007-dns-egress-blocked',
    title: 'Egress policy blocks cluster DNS (UDP/TCP 53)',
    severity: 'high',
    category: 'Cluster DNS',
    summary: 'An egress-isolating policy selects pods but neither it nor any peer policy allows DNS to kube-dns on UDP/TCP 53.',
    whyItMatters: 'Once a pod is selected for egress isolation, every destination except explicitly allowed ones is denied: including kube-dns. Service name resolution fails and applications report mysterious timeouts.',
    remediation: 'Add an egress rule allowing UDP and TCP port 53 to namespace kube-system with pod selector k8s-app: kube-dns in a single combined peer item.',
    fixExplanation: 'The default-deny egress policy stays in place, while the DNS policy adds the minimum UDP and TCP port 53 allowance to kube-dns.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: api
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: api
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-egress
  namespace: api
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: data
      ports:
        - protocol: TCP
          port: 5432
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: api
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: api
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
  namespace: api
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress: []
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-egress
  namespace: api
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-egress
  namespace: api
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: data
      ports:
        - protocol: TCP
          port: 5432
`,
  },
  {
    id: 'NP008',
    slug: 'np008-ipblock-imds-exposure',
    title: 'ipBlock 0.0.0.0/0 allows cloud metadata (169.254.169.254)',
    severity: 'critical',
    category: 'Cloud metadata / SSRF',
    summary: 'An egress or ingress rule allows 0.0.0.0/0 without excluding 169.254.169.254/32, exposing cloud instance metadata credentials.',
    whyItMatters: 'Every major cloud exposes instance credentials at link-local address 169.254.169.254. A single SSRF or compromised pod with 0.0.0.0/0 egress can steal node or workload identity credentials.',
    remediation: 'Add except: [169.254.169.254/32] to the ipBlock and prefer explicit destination allowlists (or FQDN egress controls) instead of the whole internet.',
    fixExplanation: 'The ipBlock now excludes the IMDS address while keeping a tightly scoped HTTPS egress rule. In production, also restrict destinations to known CIDRs or use an egress gateway.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: api
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: api
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-internet-egress
  namespace: api
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Egress
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
      ports:
        - protocol: TCP
          port: 443
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: api
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: api
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-internet-egress
  namespace: api
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Egress
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.169.254/32
      ports:
        - protocol: TCP
          port: 443
`,
  },
  {
    id: 'NP009',
    slug: 'np009-database-tier-exposure',
    title: 'Database tier reachable from public/frontend tier',
    severity: 'critical',
    category: 'Lateral movement',
    summary: 'A pod identified as frontend/public can reach a postgres, mysql, or redis pod under the current policy set.',
    whyItMatters: 'Direct frontend-to-database reachability bypasses API authorization and expands the blast radius of an XSS or edge compromise into full data access.',
    remediation: 'Default-deny both ingress and egress, allow only the API/backend tier to reach database ports, and remove any namespace-wide or allow-all rules that include frontend pods.',
    fixExplanation: 'The database ingress policy selects postgres pods and permits only the API pod in the app namespace using a combined namespaceSelector + podSelector peer on port 5432.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: frontend
---
apiVersion: v1
kind: Namespace
metadata:
  name: data
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: frontend
spec:
  template:
    metadata:
      labels:
        app: frontend
        tier: frontend
    spec:
      containers:
        - name: web
          image: example/web:1.0
          ports:
            - containerPort: 8080
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: postgres
  namespace: data
spec:
  template:
    metadata:
      labels:
        app: postgres
        tier: database
    spec:
      containers:
        - name: postgres
          image: postgres:16
          ports:
            - containerPort: 5432
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: frontend
---
apiVersion: v1
kind: Namespace
metadata:
  name: app
---
apiVersion: v1
kind: Namespace
metadata:
  name: data
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: frontend
spec:
  template:
    metadata:
      labels:
        app: frontend
        tier: frontend
    spec:
      containers:
        - name: web
          image: example/web:1.0
          ports:
            - containerPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: api
        tier: backend
    spec:
      containers:
        - name: api
          image: example/api:1.0
          ports:
            - containerPort: 8080
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: postgres
  namespace: data
spec:
  template:
    metadata:
      labels:
        app: postgres
        tier: database
    spec:
      containers:
        - name: postgres
          image: postgres:16
          ports:
            - containerPort: 5432
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: db-allow-api-ingress
  namespace: data
spec:
  podSelector:
    matchLabels:
      app: postgres
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: app
          podSelector:
            matchLabels:
              app: api
      ports:
        - protocol: TCP
          port: 5432
`,
  },
  {
    id: 'NP010',
    slug: 'np010-missing-policy-types',
    title: 'Missing explicit policyTypes declaration',
    severity: 'medium',
    category: 'Kubernetes inference traps',
    summary: 'NetworkPolicy omits policyTypes, relying on Kubernetes defaulting rules that are easy to misread.',
    whyItMatters: 'When policyTypes is omitted, Kubernetes always enforces Ingress and adds Egress only if there is at least one egress rule. An empty egress list does not isolate outbound traffic.',
    remediation: 'Always declare policyTypes explicitly as [Ingress], [Egress], or [Ingress, Egress] to make the policy intent reviewable and stable.',
    fixExplanation: 'Writing policyTypes: [Ingress] makes the isolation direction explicit for both Kubernetes and policy reviewers.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: app
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
          ports:
            - containerPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-ingress
  namespace: app
spec:
  podSelector:
    matchLabels:
      app: api
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: web
      ports:
        - protocol: TCP
          port: 8080
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: app
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
          ports:
            - containerPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-ingress
  namespace: app
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: web
      ports:
        - protocol: TCP
          port: 8080
`,
  },
  {
    id: 'NP011',
    slug: 'np011-port-omitted-all-ports',
    title: 'Port omitted on allow rule (all ports open)',
    severity: 'medium',
    category: 'Least privilege',
    summary: 'An allow rule specifies peers but omits ports, so every port and protocol is permitted for those peers.',
    whyItMatters: 'Least-privilege policy should name the destination port and protocol. Omitting ports turns a narrow source allowlist into access to every service the pod exposes, including debug and admin ports.',
    remediation: 'Add an explicit ports list with protocol and port to each allow rule.',
    fixExplanation: 'The rule now allows only TCP 8080 from the selected frontend pods instead of every port.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: app
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: example/web:1.0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
          ports:
            - containerPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-ingress
  namespace: app
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: web
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: app
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: example/web:1.0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
          ports:
            - containerPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-ingress
  namespace: app
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: web
      ports:
        - protocol: TCP
          port: 8080
`,
  },
  {
    id: 'NP012',
    slug: 'np012-orphan-networkpolicy',
    title: 'NetworkPolicy targets zero pods (orphan selector)',
    severity: 'medium',
    category: 'Policy hygiene',
    summary: 'The policy podSelector does not match any Pod, Deployment, or StatefulSet template in its namespace.',
    whyItMatters: 'A typo in a label or namespace silently turns a security policy into dead configuration. Teams believe a workload is protected when it is not.',
    remediation: 'Verify the namespace and matchLabels against actual pod labels, or delete the stale policy.',
    fixExplanation: 'Changing the selector from api-typo to api makes the policy target the running api pod.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: app
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-deny
  namespace: app
spec:
  podSelector:
    matchLabels:
      app: api-typo
  policyTypes:
    - Ingress
  ingress: []
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: app
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-deny
  namespace: app
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Ingress
  ingress: []
`,
  },
  {
    id: 'NP013',
    slug: 'np013-cross-namespace-egress-unscoped',
    title: 'Cross-namespace traffic peer omits namespaceSelector',
    severity: 'medium',
    category: 'Cross-namespace scope',
    summary: 'A peer uses podSelector alone, but pods with those labels exist in another namespace; podSelector alone only matches the policy namespace.',
    whyItMatters: 'A podSelector without namespaceSelector never selects pods in other namespaces. Cross-namespace traffic from the matching pod is denied even though the policy looks like it allows it.',
    remediation: 'Add a namespaceSelector for the source or destination namespace and keep both selectors in the same peer item. Confirm whether the intent is same-namespace or cross-namespace access.',
    fixExplanation: 'The source namespace is selected explicitly and combined with the pod selector in one peer item so cross-namespace traffic from the frontend pod is allowed as intended.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: app
---
apiVersion: v1
kind: Namespace
metadata:
  name: frontend
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
          ports:
            - containerPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: frontend
spec:
  template:
    metadata:
      labels:
        app: frontend
    spec:
      containers:
        - name: web
          image: example/web:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-ingress
  namespace: app
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: frontend
      ports:
        - protocol: TCP
          port: 8080
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: app
---
apiVersion: v1
kind: Namespace
metadata:
  name: frontend
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: app
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      containers:
        - name: api
          image: example/api:1.0
          ports:
            - containerPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: frontend
spec:
  template:
    metadata:
      labels:
        app: frontend
    spec:
      containers:
        - name: web
          image: example/web:1.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-ingress
  namespace: app
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: frontend
          podSelector:
            matchLabels:
              app: frontend
      ports:
        - protocol: TCP
          port: 8080
`,
  },
  {
    id: 'NP014',
    slug: 'np014-kube-system-unrestricted-ingress',
    title: 'Sensitive namespace kube-system has unrestricted ingress',
    severity: 'high',
    category: 'Cluster control plane',
    summary: 'kube-system has no default-deny ingress policy, leaving control-plane and DNS add-on pods reachable from arbitrary workloads.',
    whyItMatters: 'kube-system hosts cluster DNS, ingress controllers, CSI drivers, and cloud controllers, often with elevated privileges and node credentials. Workloads should not be able to connect to them freely.',
    remediation: 'Add a default-deny ingress policy in kube-system, then explicitly allow required control-plane and DNS traffic on specific ports.',
    fixExplanation: 'The kube-system default-deny policy isolates all pods for ingress. The companion allow-dns policy re-opens only UDP/TCP 53 to kube-dns from any namespace.',
    badYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: kube-system
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: coredns
  namespace: kube-system
spec:
  template:
    metadata:
      labels:
        k8s-app: kube-dns
    spec:
      containers:
        - name: coredns
          image: registry.k8s.io/coredns/coredns:v1.11.1
          ports:
            - name: dns
              containerPort: 53
              protocol: UDP
            - name: dns-tcp
              containerPort: 53
              protocol: TCP
`,
    goodYaml: `apiVersion: v1
kind: Namespace
metadata:
  name: kube-system
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: coredns
  namespace: kube-system
spec:
  template:
    metadata:
      labels:
        k8s-app: kube-dns
    spec:
      containers:
        - name: coredns
          image: registry.k8s.io/coredns/coredns:v1.11.1
          ports:
            - name: dns
              containerPort: 53
              protocol: UDP
            - name: dns-tcp
              containerPort: 53
              protocol: TCP
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: kube-system
spec:
  podSelector: {}
  policyTypes:
    - Ingress
  ingress: []
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-ingress
  namespace: kube-system
spec:
  podSelector:
    matchLabels:
      k8s-app: kube-dns
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector: {}
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
`,
  },
];

export const RULES_BY_ID = new Map(RULES.map((rule) => [rule.id, rule]));
export const RULES_BY_SLUG = new Map(RULES.map((rule) => [rule.slug, rule]));

export function ruleDocsPath(ruleId: string): string {
  const rule = RULES_BY_ID.get(ruleId);
  return rule ? `/rules/${rule.slug}` : `${REPO}#${ruleId.toLowerCase()}`;
}
