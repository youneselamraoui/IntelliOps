# Étape 1 : un conteneur avec Node + Maven qui construit le thème
FROM node:22-slim AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends maven \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package*.json ./
RUN npm ci --fetch-retries=5 --fetch-timeout=600000
COPY . .
RUN npm run build-keycloak-theme

# Étape 2 : pour récupérer seulement le .jar
FROM scratch AS jar
COPY --from=build /app/dist_keycloak/*.jar /

# Étape 3 : Keycloak avec le thème IntelliOps déjà dedans (pour l'équipe)
FROM quay.io/keycloak/keycloak:26.0 AS keycloak
COPY --from=build /app/dist_keycloak/keycloak-theme-for-kc-all-other-versions.jar /opt/keycloak/providers/