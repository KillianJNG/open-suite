# TLS lab: owned server identity and native HTTP history

This is an opt-in mode for testing an HTTPS service for which you control the
actual server certificate and private key. It uses standard JSSE TLS, with
normal certificate validation. It does not generate malformed certificates,
exploit CVE-2026-114015, or disable certificate pinning.

## Allowlist

The source-level default is `DEFAULT_HOSTS` in
`src/opensuite/proxy/TlsLabPolicy.java`:

```java
static final String DEFAULT_HOSTS = "test.com";
```

Change that line and rebuild, or override it at launch (no rebuild needed):

```bash
./build.sh
JAVA_TOOL_OPTIONS="-Dopensuite.tls.lab.enabled=true -Dopensuite.tls.lab.hosts=test.com" ./run.sh
```

The list accepts exact DNS names separated by commas or newlines. No wildcard,
URL, suffix matching, IP or nonstandard port. Invalid lists fail closed.
Use an explicitly enumerated subdomain only if its valid certificate covers it.
The mode is disabled by default; restart the application without the lab flags
to restore the upstream behaviour.

## Listener setup

- Use an explicit proxy listener bound to the private lab interface and a
  chosen proxy port (for example 8080).
- In its certificate settings select **Custom** and load the legitimate
  server PKCS#12 file for the allowlisted domain. Use the private key stored
  on the lab computer; never commit the PKCS#12, key or password to GitHub.
- Do not enable invisible proxying, redirect settings or forced TLS.
- Configure the iPhone's manual HTTP proxy to the lab computer's address and
  listener port.
- The certificate must be current, trusted by the local Java trust store and
  contain the exact DNS name in its SAN. The iPhone must also independently
  accept the certificate. Applications with a different pin can reject it.

## Code paths and preservation of the native history

- `src/opensuite/proxy/TlsLabPolicy.java`: default allowlist, launch flags,
  exact hostname matching, local identity verification using the standard
  Java trust manager, and SSL context creation with the supplied identity.
- `src/opensuite/proxy/ProxyServer.java`: the normal CONNECT path delegates
  non-allowlisted HTTPS to the existing byte-for-byte TLS pass-through.
  Invisible TLS is always passed through in this mode. For an eligible
  CONNECT, no fallback to generated CA certificates is allowed.
- Decrypted, authorized HTTPS exchanges use the existing proxy processing
  path and the native `LogEntry` / message store. They remain available
  to HTTP History, Intercept, Repeater and Intruder. The history guard
  excludes exchanges outside the HTTPS lab allowlist; normal HTTP forwarding
  otherwise remains upstream behavior.
- Existing TLS pass-through and target scope policies may further restrict
  traffic. No application or server certificate trust check is weakened.

## Verification

Run the upstream `./test.sh` with its pinned JDK to exercise the added
`TlsLabPolicyTest` and the existing proxy regression tests. Use a disposable
project to test HTTP History with a service that you control, and verify a
second HTTPS hostname stays end-to-end encrypted and absent from the history.

This is not a BoringFail exploit integration. To determine whether a device
needs the CVE-2026-114015 update, use a dedicated non-intercepting certificate
validation check in a controlled environment and compare patched vs unpatched
devices. No credential capture or TLS downgrade is required.
