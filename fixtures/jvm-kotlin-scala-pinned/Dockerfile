FROM gradle:8.14-jdk21 AS build
WORKDIR /src
COPY . .
RUN gradle --no-daemon installDist

FROM eclipse-temurin:27-jre
COPY --from=build /src/build/install/edge-gateway /opt/edge-gateway
ENTRYPOINT ["/opt/edge-gateway/bin/edge-gateway"]
