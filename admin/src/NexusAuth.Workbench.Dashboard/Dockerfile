# Base images are pinned by digest; update the version label and digest together.
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS build
WORKDIR /app
ARG NPM_REGISTRY=https://registry.npmjs.org

RUN corepack enable \
    && corepack prepare pnpm@11.10.0 --activate

COPY admin/src/NexusAuth.Workbench.Dashboard/package.json \
    admin/src/NexusAuth.Workbench.Dashboard/pnpm-lock.yaml \
    admin/src/NexusAuth.Workbench.Dashboard/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile --registry="$NPM_REGISTRY"

COPY admin/src/NexusAuth.Workbench.Dashboard/ ./
RUN pnpm run build

FROM nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10 AS runtime
COPY admin/src/NexusAuth.Workbench.Dashboard/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80

HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=6 \
    CMD wget --quiet --spider http://127.0.0.1/ || exit 1
