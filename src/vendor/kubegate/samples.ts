// Production-like demo inputs that trigger the full KubeGate rule set.

export const demoManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  labels:
    app: checkout-api
spec:
  replicas: 1
  selector:
    matchLabels:
      app: checkout-api
  template:
    metadata:
      labels:
        app: checkout-api
    spec:
      hostNetwork: true
      hostPID: true
      securityContext:
        runAsUser: 0
      containers:
        - name: checkout-api
          image: ghcr.io/acme/checkout-api:latest
          securityContext:
            privileged: true
            capabilities:
              add: ["SYS_ADMIN", "NET_ADMIN"]
          env:
            - name: DATABASE_URL
              value: postgres://checkout@db.internal:5432/checkout
          volumeMounts:
            - name: docker-sock
              mountPath: /var/run/docker.sock
      volumes:
        - name: docker-sock
          hostPath:
            path: /var/run/docker.sock
            type: Socket
`;

export const demoDockerfile = `FROM node:latest
WORKDIR /app
ENV DATABASE_PASSWORD=prod-password-example
RUN curl -fsSL https://example.com/install.sh | sh
COPY package.json ./
RUN npm install --omit=dev
COPY . .
EXPOSE 3000
CMD ["node", "server.js"]
`;
