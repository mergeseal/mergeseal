# Build from the repository root:
#   docker build -f integrations/bitbucket/Dockerfile -t mergeseal-bitbucket .
# This repository does not publish the image.
FROM node:22-bookworm-slim

RUN apt-get update \
	&& apt-get install -y --no-install-recommends ca-certificates git \
	&& rm -rf /var/lib/apt/lists/*

WORKDIR /opt/mergeseal
COPY package.json package-lock.json tsconfig.json ./
COPY src ./src
COPY integrations/lib ./integrations/lib
COPY integrations/bitbucket/pipe.sh /usr/local/bin/pipe.sh
RUN npm ci \
	&& npm run build \
	&& npm prune --omit=dev \
	&& chmod 0755 /usr/local/bin/pipe.sh \
	&& rm -rf /root/.npm

WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/pipe.sh"]
