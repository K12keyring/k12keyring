FROM quay.io/keycloak/keycloak:26.8.2

USER 0
RUN mkdir -p /opt/keycloak/data/import \
    && chown 1000:0 /opt/keycloak/data /opt/keycloak/data/import
USER 1000

COPY --chown=1000:0 realm/k12-realm.json /opt/keycloak/data/import/k12-realm.json
COPY --chown=1000:0 entrypoint.sh /opt/keycloak/entrypoint.sh
COPY --chown=1000:0 configure-demo.sh /opt/keycloak/configure-demo.sh

ENTRYPOINT ["bash", "/opt/keycloak/entrypoint.sh"]
