# Base images are pinned by digest; update the version label and digest together.
FROM mcr.microsoft.com/dotnet/sdk:10.0.405@sha256:20ea3ff66cb468380b277c332b64cf816a385e44179a11f43fbd9385de4b0f60 AS build
WORKDIR /src

COPY Directory.Build.props Directory.Packages.props nuget.config ./
COPY src/ src/

RUN dotnet restore src/NexusAuth.Host/NexusAuth.Host.csproj
RUN dotnet publish src/NexusAuth.Host/NexusAuth.Host.csproj \
    --configuration Release \
    --output /app/publish \
    --no-restore \
    --no-self-contained

FROM 18790997531/dotnet-runtime-coverage:10.0-beta-v1@sha256:36335d7365cbe2733d37a34f8547aff155b7d366715eaf8dca2d4b12cb7a46c4 AS runtime
WORKDIR /app

# CI 生成 start.sh 时会传入这个构建参数。
ARG coverage=false
ENV COVERAGE=${coverage}
# 应用和 coverage sidecar 的默认监听端口由启动脚本传给进程。
ENV ASPNETCORE_HTTP_PORTS=8080 \
    SIDECAR_PORT=6200

RUN apt-get update \
    && apt-get install -y --no-install-recommends libgssapi-krb5-2 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build --chown=$APP_UID:$APP_UID /app/publish .
# 部署平台从镜像中读取这个项目级配置文件。
COPY deploy.toml /app/deploy.toml
COPY start.sh /app/start.sh
RUN chmod 0555 /app/start.sh \
    && test -x /app/start.sh \
    && mkdir -p /app/App_Data /app/logs /home/app/.aspnet/DataProtection-Keys \
    && chown -R "$APP_UID:$APP_UID" /app /home/app

ENV HOME=/home/app
USER $APP_UID

HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=12 \
    CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080'

ENTRYPOINT ["/app/start.sh"]
