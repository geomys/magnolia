# Magnolia divergences from ACME

Magnolia diverges from the [RFC 8555] ACME spec in the following ways:

## [Section 6.3](https://www.rfc-editor.org/info/rfc8555#section-6.3)

Certificates are served to GET requests, instead of returning a 405, and
POST-as-GET requests are not authenticated.

## [Section 7.1.2](https://www.rfc-editor.org/info/rfc8555#section-7.1.2)

Account objects do not have the `orders` field.

## [Section 7.5.2](https://www.rfc-editor.org/info/rfc8555#section-7.5.2)

Authorizations can't be deactivated. They belong to a single order and expire
with it.

## [Section 7.6](https://www.rfc-editor.org/info/rfc8555#section-7.6)

Certificates can't be revoked through ACME, and the directory has no
`revokeCert` field. Revocation is requested out of band.

[RFC 8555]: https://www.rfc-editor.org/info/rfc8555
