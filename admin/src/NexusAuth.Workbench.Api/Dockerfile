# Base images are pinned by digest; update the version label and digest together.
FROM mcr.microsoft.com/dotnet/sdk:10.0.405@sha256:20ea3ff66cb468380b277c332b64cf816a385e44179a11f43fbd9385de4b0f60 AS build
WORKDIR /src

COPY Directory.Build.props Directory.Packages.props nuget.config ./
COPY src/ src/
COPY admin/src/NexusAuth.Extension/ admin/src/NexusAuth.Extension/
COPY admin/src/NexusAuth.Workbench.Api/ admin/src/NexusAuth.Workbench.Api/

RUN dotnet restore admin/src/NexusAuth.Workbench.Api/NexusAuth.Workbench.Api.csproj
RUN dotnet publish admin/src/NexusAuth.Workbench.Api/NexusAuth.Workbench.Api.csproj \
    --configuration Release \
    --output /app/publish \
    --no-restore \
    --no-self-contained

FROM mcr.microsoft.com/dotnet/aspnet:10.0.16@sha256:482bca7e7729e4a3231f67968b91a9ae167943e8d9f1c9b3e8f4ec0216c3afeb AS runtime
WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libgssapi-krb5-2 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build --chown=$APP_UID:$APP_UID /app/publish .
RUN mkdir -p /app/logs /home/app/.aspnet/DataProtection-Keys \
    && chown -R "$APP_UID:$APP_UID" /app /home/app

ENV HOME=/home/app
USER $APP_UID
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=12 \
    CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080'

ENTRYPOINT ["dotnet", "NexusAuth.Workbench.Api.dll"]
