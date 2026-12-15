# Base images are pinned by digest; update the version label and digest together.
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:8e275ae10c1e25bad09a33afd15ae38a96fb8c7b7183b3a158a35d58e4dd46da AS build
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

FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:70aed2775011f119f2f2cca25a498b252db7bd67e6a683fd2b76ac729c21e784 AS runtime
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
