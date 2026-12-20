FROM node:22-alpine

WORKDIR /workspace
COPY dist/cli.js /usr/local/bin/borea
RUN chmod 0755 /usr/local/bin/borea

USER node
ENTRYPOINT ["borea", "mcp"]
