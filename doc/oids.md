# The Geomys PEN OID arc

This document describes the allocated OIDs under the Geomys PEN arc 1.3.6.1.4.1.66252.

| OID                      | Description           |
| ---                      | ---                   |
| 66252.0                  | unused                |
| 66252.{1-99}             | CA cosigners / CA IDs |
| 66252.{1-99}.0.1         | issuance logs         |
| 66252.{1-99}.1.1.{0-}    | landmarks             |
| 66252.{1-99}.2.1.{0-}    | landmark groups       |
| 66252.{100-127}          | mirroring cosigners   |
| 66252.128                | testing arc           |
| 66252.128.0              | [testing mirroring cosigner][] |
| 66252.128.{1-99}         | testing CA cosigners / CA IDs  |
| 66252.128.{1-99}.{0-2}.1 | testing issuance logs, landmarks, and landmark groups |
| 66252.128.{100-127}      | testing mirroring cosigners    |
| 66252.99999              | INSECURE experiments arc       |
| 66252.99999.{1-}         | INSECURE experiment CA cosigners / CA IDs |
| 66252.99999.{1-}.0.1     | INSECURE experiment issuance logs |

## 66252.128.{1-4}

Testing CAs for the Chrome test root store.

```
https://testing-1.magnolia-ca.dev
https://testing-2.magnolia-ca.dev
https://testing-3.magnolia-ca.dev
https://testing-4.magnolia-ca.dev
```

## 66252.99999.1

Shadow issuance experiment, a load test.

```
https://shadow.exp.magnolia-ca.dev/66252.99999.1
```

## 66252.99999.2

ACME CA that validates nothing, for testing ACME clients.

```
https://insecure.exp.magnolia-ca.dev/66252.99999.2
```

[testing mirroring cosigner]: https://groups.google.com/a/chromium.org/g/mtcs/c/pn-h-vY9JhE
