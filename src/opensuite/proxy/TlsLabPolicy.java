package opensuite.proxy;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Opt-in TLS lab policy for a listener with a legitimate, locally supplied server
 * identity. Never substitutes or modifies a certificate, never installs a CA,
 * and never falls back to a newly minted identity for an allowed host.
 */
final class TlsLabPolicy {
    static final String ENABLED_PROPERTY = "opensuite.tls.lab.enabled";
    static final String HOSTS_PROPERTY = "opensuite.tls.lab.hosts";

    // Edit here for a source-level default, or override at launch.
    static final String DEFAULT_HOSTS = "test.com";

    private TlsLabPolicy() {}

    static boolean enabled() {
        return Boolean.getBoolean(ENABLED_PROPERTY);
    }

    static boolean allows(String host, int port) {
        return matches(System.getProperty(HOSTS_PROPERTY, DEFAULT_HOSTS), host, port);
    }

    /** Exact DNS names only. Blank or invalid lists fail closed. */
    static boolean matches(String list, String host, int port) {
        if (list == null || host == null || port != 443) return false;
        String target = dnsName(host);
        if (target == null) return false;
        Set<String> names = new HashSet<>();
        for (String item : list.split("[,\\r\\n]", -1)) {
            if (item.isBlank()) continue;
            String name = dnsName(item.trim());
            if (name == null) return false;
            names.add(name);
        }
        return names.contains(target);
    }

    private static String dnsName(String host) {
        if (host == null || host.length() > 253) return null;
        String name = host.toLowerCase(Locale.ROOT);
        if (!name.contains(".") || !name.matches("[a-z0-9.-]+") || !name.matches(".*[a-z].*")) return null;
        for (String label : name.split("\\.", -1)) {
            if (label.isEmpty() || label.length() > 63 || label.startsWith("-") || label.endsWith("-")) return null;
        }
        return name;
    }

    /** Read and verify the same server identity that JSSE will use. */
    static SSLContext contextFor(String host, ProxyListener cfg) throws Exception {
        if (!allows(host, 443)) throw new IOException("Host is not in the TLS lab allowlist.");
        if (cfg.cert != ProxyListener.Cert.CUSTOM || cfg.certFile == null || cfg.certFile.isBlank()) {
            throw new IOException("TLS lab requires a locally supplied server PKCS#12 certificate.");
        }
        if (cfg.invisible || cfg.forceTls || cfg.redirectPort != 0 ||
                (cfg.redirectHost != null && !cfg.redirectHost.isBlank())) {
            throw new IOException("TLS lab requires an explicit proxy listener with no redirect or forced TLS.");
        }

        char[] password = (cfg.certPassword == null ? "" : cfg.certPassword).toCharArray();
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (InputStream input = Files.newInputStream(Path.of(cfg.certFile))) {
                store.load(input, password);
            }
            List<String> keys = java.util.Collections.list(store.aliases()).stream().filter(alias -> {
                try { return store.isKeyEntry(alias); }
                catch (Exception e) { throw new IllegalStateException(e); }
            }).toList();
            if (keys.size() != 1 || !(store.getKey(keys.get(0), password) instanceof PrivateKey)) {
                throw new IOException("TLS lab requires exactly one server private key.");
            }
            Certificate[] supplied = store.getCertificateChain(keys.get(0));
            if (supplied == null || supplied.length == 0) throw new IOException("No server certificate chain.");
            X509Certificate[] chain = new X509Certificate[supplied.length];
            for (int i = 0; i < supplied.length; i++) {
                if (!(supplied[i] instanceof X509Certificate cert)) throw new IOException("Not an X.509 certificate.");
                cert.checkValidity();
                chain[i] = cert;
            }
            X509Certificate leaf = chain[0];
            if (leaf.getBasicConstraints() >= 0 || !hasExactDnsIdentity(leaf, host))
                throw new IOException("The legitimate leaf certificate must contain the exact allowed DNS name.");
            TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trust.init((KeyStore) null);
            X509TrustManager validator = null;
            for (TrustManager manager : trust.getTrustManagers()) {
                if (manager instanceof X509TrustManager x509) { validator = x509; break; }
            }
            if (validator == null) throw new IOException("No standard X.509 trust manager.");
            String authType = switch (leaf.getPublicKey().getAlgorithm()) {
                case "RSA" -> "RSA";
                case "EC" -> "ECDHE_ECDSA";
                default -> throw new IOException("Unsupported TLS lab server key type.");
            };
            validator.checkServerTrusted(chain, authType);

            KeyManagerFactory keysForTls = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keysForTls.init(store, password);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(keysForTls.getKeyManagers(), trust.getTrustManagers(), null);
            return context;
        } finally {
            Arrays.fill(password, (char) 0);
        }
    }

    private static boolean hasExactDnsIdentity(X509Certificate certificate, String host) throws Exception {
        String target = dnsName(host);
        if (target == null) return false;
        var names = certificate.getSubjectAlternativeNames();
        if (names == null) return false;
        for (List<?> name : names) {
            if (name.size() >= 2 && Integer.valueOf(2).equals(name.get(0)) && name.get(1) instanceof String value
                    && target.equals(dnsName(value))) return true;
        }
        return false;
    }
}
