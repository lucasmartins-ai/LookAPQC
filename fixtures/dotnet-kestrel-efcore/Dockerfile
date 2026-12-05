FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY . .
RUN dotnet publish Acme.Auth.csproj -c Release -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0-resolute
WORKDIR /app
COPY --from=build /app .
ENTRYPOINT ["dotnet", "Acme.Auth.dll"]
