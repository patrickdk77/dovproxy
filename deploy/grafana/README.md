# Grafana dashboard for dovproxy

`dovproxy.json` reads the proxies' `/metrics` on the admin port and the replicators' `/metrics` on `replicate.metrics.listen`. Its `namespace` and `pod` variables list every target that exports `dovproxy_build_info` or `dovproxy_replicate_link_up`. Prometheus has to put `namespace` and `pod` labels on both kinds of target, as Kubernetes service discovery does. A replicator that runs outside Kubernetes needs those labels set in its scrape config, or the replicator row stays empty.

Import it with the Prometheus data source as `DS_PROMETHEUS`.
