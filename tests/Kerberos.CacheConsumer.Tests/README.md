# Kerberos cache consumer checks

Run the FILE path and metadata checks from the repository root.

```sh
dotnet run --project tests/Kerberos.CacheConsumer.Tests -c Release
```

To also verify eviction and reacquisition with KDC-issued service tickets, set `KERBEROS_TEST_KDC` to the KDC's `host:port` and supply `KERBEROS_TEST_REALM`, `KERBEROS_TEST_USERNAME`, `KERBEROS_TEST_PASSWORD`, `KERBEROS_TEST_SERVICE`, and `KERBEROS_TEST_CACHE_SECOND_SERVICE`. The pinned MIT KDC fixture provides `HTTP/host.test.gokrb5` and `host/host.test.gokrb5` for the two service settings. [MIT KDC fixture setup](../../docs/upstream-baseline.md#kdc-and-server-tests)
