FROM ubuntu:26.04
RUN mkdir -p /var/lib/sensifai-sil/pki && chown -R 65534:65534 /var/lib/sensifai-sil
COPY target/release/sil-sim-ot /usr/local/bin/sil-sim-ot
USER 65534:65534
EXPOSE 14840 14841 15020 19100
ENTRYPOINT ["/usr/local/bin/sil-sim-ot"]
