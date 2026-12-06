# Ruby, PHP and other languages

Neither Ruby nor PHP has post-quantum algorithms in its standard library as of December 2026. Both use the system OpenSSL for TLS, so **TLS becomes hybrid when the OpenSSL they're built against is 3.5+**: check `ruby -ropenssl -e 'puts OpenSSL::OPENSSL_LIBRARY_VERSION'` or `php -r 'echo OPENSSL_VERSION_TEXT;'` in the production image.

For application-level ML-KEM or ML-DSA:

- **Ruby:** `OpenSSL::PKey.generate_key("ML-DSA-65")` works where the linked OpenSSL is 3.5+ and the openssl gem passes the name through; check before relying on it. Otherwise call a service in a language that has the algorithms.
- **PHP:** `openssl_*` functions don't expose ML-KEM/ML-DSA. Use a service, or FFI to OpenSSL 3.5+ / liboqs.

For any language: find the key generation, sign/verify, encrypt/decrypt and key-agreement calls of its crypto libraries, then apply the same triage. TLS usually comes from the runtime's OpenSSL or the OS, so check that first.
